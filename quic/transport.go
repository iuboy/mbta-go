package quic

import (
	"context"
	"crypto/rand"
	"crypto/tls" //nolint:gosec // GM 模式下 tls.Config 是占位参数（GMCryptoSetup 忽略），见 Listen/Dial
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iuboy/mbta-go/core"
	"github.com/iuboy/pollux-go/sm2"
	"github.com/iuboy/pollux-go/smx509"
	"github.com/iuboy/pollux-go/tls13gm"
	"github.com/quic-go/quic-go"
)

// ALPNProtocol 是 QUIC binding（QUIC + RFC 8998 国密）的 ALPN 标识。
// mbta/1（TLS 1.3）已除名（docs/plan-quic-upgrade.md §7：QUIC 原地迁移恒 mbta/2）。
const ALPNProtocol = "mbta/2"

// 默认传输参数：配置未显式指定时使用。(H-3)
const (
	defaultIdleTimeout        = 60 * time.Second // 未配置时的连接最大空闲时长
	defaultMaxIncomingStreams = 256              // 单连接并发 QUIC 流上限
)

// QUIC 流控接收窗口，按 maxBatchBytes 调优（默认窗口偏小会触发额外 BLOCKED 帧往返）。
const (
	initialStreamWnd     = 8 * 1024 * 1024   // 8 MiB，匹配单 batch 上限
	initialConnectionWnd = 64 * 1024 * 1024  // 64 MiB
	maxStreamWnd         = 16 * 1024 * 1024  // 16 MiB
	maxConnectionWnd     = 128 * 1024 * 1024 // 128 MiB
)

// ServerCredentials 是服务端国密凭证（PEM 文件路径）。证书 MUST 为 SM2 证书
// （非 SM2 公钥在构造期 fail-closed 拒绝）；私钥 MUST 为 SM2 私钥（PKCS8 PEM，
// 与 test/data/ntls/gen_certs.go 输出同形）。
//
// GM 握手层不支持 mTLS（客户端证书）——旧 TLS 1.3 凭证的 CAFile/ClientAuth
// 字段已随 mbta/1 除名一并删除，客户端认证由 MBTA 应用层 token_proof 承担。
type ServerCredentials struct {
	CertFile string // 服务端 SM2 证书 PEM
	KeyFile  string // 服务端 SM2 私钥 PEM
}

// TransportServerConfig 是服务端 QUIC 配置。
type TransportServerConfig struct {
	Address            string             // 监听地址（如 "0.0.0.0:7400"）
	Credentials        *ServerCredentials // 国密凭证（nil 报错，见 buildServerGMConfig）
	MaxIncomingStreams int64              // 单连接并发 QUIC 流上限
	IdleTimeout        time.Duration      // 连接空闲超时
}

// ClientCredentials 是客户端国密校验配置。
type ClientCredentials struct {
	CAFile             string // 校验服务端证书的 CA 根证书 PEM（SM2 证书）
	ServerName         string // 证书校验用的服务端主机名
	InsecureSkipVerify bool   // 跳过证书校验（仅开发用，生产禁用）
}

// TransportClientConfig 是客户端 QUIC 配置。
type TransportClientConfig struct {
	Server      string             // 服务端地址（如 "localhost:7400"）
	Credentials *ClientCredentials // 校验配置（nil 报错，见 buildClientGMConfig）
	IdleTimeout time.Duration      // 连接空闲超时
}

// loadServerCert 加载服务端 SM2 证书与私钥（fail-closed：非 SM2 公钥/私钥拒绝）。
// 证书类型是标准库 *x509.Certificate（smx509 与标准库共享证书类型，SM2 性质
// 由公钥具体类型承载——quicgm 同判）。
func loadServerCert(certFile, keyFile string) (*x509.Certificate, *sm2.PrivateKey, error) {
	certPEM, err := readFile(certFile)
	if err != nil {
		return nil, nil, core.WrapError(core.ErrCodeTLS, "read server cert", err)
	}
	cert, err := smx509.ParseCertificatePEM(certPEM)
	if err != nil {
		return nil, nil, core.WrapError(core.ErrCodeTLS, "parse server cert", err)
	}
	if _, ok := cert.PublicKey.(*sm2.PublicKey); !ok {
		return nil, nil, core.NewError(core.ErrCodeTLS,
			fmt.Sprintf("server cert public key is %T, want SM2 (RFC 8998 requires SM2 certificates)", cert.PublicKey))
	}
	keyPEM, err := readFile(keyFile)
	if err != nil {
		return nil, nil, core.WrapError(core.ErrCodeTLS, "read server key", err)
	}
	key, err := sm2.ParsePrivateKeyFromPEM(keyPEM)
	if err != nil {
		return nil, nil, core.WrapError(core.ErrCodeTLS, "parse server key", err)
	}
	return cert, key, nil
}

// readFile 读 PEM 文件（统一入口校验：空路径报配置错误）。
func readFile(path string) ([]byte, error) {
	if path == "" {
		return nil, core.NewError(core.ErrCodeCredential, "credential file path is empty")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return b, nil
}

// ticketTEKRotation 是会话票据加密密钥（TEK）的轮换周期。
const ticketTEKRotation = time.Hour

// ticketTEKs 提供会话票据加密密钥（TEK，newest-first [current, previous]）。
//
// MBTA 已整体移除会话票据语义（spec §12.4）：本库客户端不缓存/不使用 PSK 恢复，
// 0-RTT 恒关（Allow0RTT=false）。但 fork 的服务端握手流程 MUST 签发
// NewSessionTicket（tls13gm 无禁发开关，nil 即报错），故提供有界轮换的 TEK 使
// NST 可签发——票据对 MBTA 语义惰性，仅满足 TLS 1.3 收尾流程。
func ticketTEKs() func() [][]byte {
	var mu sync.Mutex
	current := newTEK()
	previous := newTEK()
	start := time.Now()
	return func() [][]byte {
		mu.Lock()
		defer mu.Unlock()
		if time.Since(start) >= ticketTEKRotation {
			previous = current
			current = newTEK()
			start = time.Now()
		}
		return [][]byte{current, previous}
	}
}

// newTEK 生成一条 16 字节 TEK（SM4 密钥长度；crypto/rand）。
func newTEK() []byte {
	k := make([]byte, 16)
	if _, err := rand.Read(k); err != nil {
		// crypto/rand 失败即系统熵源故障：panic 优于静默降级到可预测密钥。
		panic("quic: generate ticket TEK: " + err.Error())
	}
	return k
}

// buildServerGMConfig 从凭证构造 tls13gm 服务端握手配置。
func buildServerGMConfig(cfg *ServerCredentials) (*tls13gm.ServerConfig, error) {
	if cfg == nil {
		return nil, core.NewError(core.ErrCodeCredential, "server credentials required")
	}
	cert, key, err := loadServerCert(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, err
	}
	return &tls13gm.ServerConfig{
		Certificate:       cert,
		PrivateKey:        key,
		SessionTicketKeys: ticketTEKs(),
		NextProtos:        []string{ALPNProtocol},
		// AllowEarlyData 恒 false（缺省零值）：0-RTT 拒绝（§12.4 + 审查 P2）。
		// TransportParameters/DCID 由 fork 的 GMCryptoSetup 按 QUIC 层注入。
	}, nil
}

// buildClientGMConfig 从校验配置构造 tls13gm 客户端握手配置（cfg 为 nil 时
// 报错，不提供默认配置）。
func buildClientGMConfig(cfg *ClientCredentials) (*tls13gm.ClientConfig, error) {
	if cfg == nil {
		// 指引自洽：InsecureSkipVerify 是 *ClientCredentials 的字段，cfg 为 nil
		// 时不存在「显式设置」的途径——正确指引是传入非 nil 凭证。
		return nil, core.NewError(core.ErrCodeCredential,
			"client credentials required: pass non-nil ClientCredentials (CAFile for verification, or InsecureSkipVerify=true for development)")
	}
	var roots *smx509.CertPool
	if cfg.CAFile != "" {
		caPEM, err := readFile(cfg.CAFile)
		if err != nil {
			return nil, core.WrapError(core.ErrCodeTLS, "read CA cert", err)
		}
		ca, err := smx509.ParseCertificatePEM(caPEM)
		if err != nil {
			return nil, core.WrapError(core.ErrCodeTLS, "parse CA cert", err)
		}
		roots = smx509.NewCertPool()
		roots.AddCert(ca)
	}
	return &tls13gm.ClientConfig{
		ServerName:         cfg.ServerName,
		Roots:              roots,
		InsecureSkipVerify: cfg.InsecureSkipVerify,
		NextProtos:         []string{ALPNProtocol},
	}, nil
}

// buildQUICConfig 组装 GM 模式的 quic.Config（双侧共用：GMSM4GCM 开启 +
// 对应视角的握手配置 + 统一传输参数）。
//
// tls.Config 在 GM 模式下被 GMCryptoSetup 忽略——传非 nil 占位以通过
// quic-go 入口的空值检查（pollux-go quicgm 同形态）。
func buildQUICConfig(gm *quic.GMHandshakeConfig, idleTimeout time.Duration, maxStreams int64) *quic.Config {
	if idleTimeout <= 0 {
		idleTimeout = defaultIdleTimeout
	}
	cfg := &quic.Config{
		GMSM4GCM:                       true,
		GMHandshakeConfig:              gm,
		MaxIdleTimeout:                 idleTimeout,
		KeepAlivePeriod:                idleTimeout / 3,
		InitialStreamReceiveWindow:     initialStreamWnd,
		InitialConnectionReceiveWindow: initialConnectionWnd,
		MaxStreamReceiveWindow:         maxStreamWnd,
		MaxConnectionReceiveWindow:     maxConnectionWnd,
		// Allow0RTT=false（审查 P2 裁决 + §12.4 票据移除）：服务端不签发票据、
		// 不接受 0-RTT；本库客户端从不使用 0-RTT。
		Allow0RTT:       false,
		EnableDatagrams: true, // SupportsDatagram()=true 的前置条件（RFC 9221，§11.4）
	}
	if maxStreams > 0 {
		cfg.MaxIncomingStreams = maxStreams
	}
	return cfg
}

// Listener 包装 QUIC listener，接受 MBTA QUIC 连接（持有底层 UDP socket，
// Close 时一并释放）。
type Listener struct {
	listener *quic.Listener
	conn     *net.UDPConn // 底层 UDP socket；quic.Listener.Close 不会关闭它
	config   TransportServerConfig
}

// Listen 创建 GM QUIC listener（RFC 8998，ALPN mbta/2；构造期 fail-fast：
// 凭证缺失/非 SM2 即报错。应用默认传输参数与流控窗口，见本文件常量注释）。
// 无 ctx 参数：listener 创建本身无阻塞等待，accept 阶段的取消语义由
// Server.Start 的 AcceptLoop 承担。与 ntls.Listen 同构签名（双 binding
// Listen 面对称；ctx 死参数经破坏性收口移除）。
func Listen(cfg TransportServerConfig) (*Listener, error) {
	gmSrv, err := buildServerGMConfig(cfg.Credentials)
	if err != nil {
		return nil, err
	}

	var maxStreams int64 = defaultMaxIncomingStreams
	if cfg.MaxIncomingStreams > 0 {
		maxStreams = cfg.MaxIncomingStreams
	}
	quicCfg := buildQUICConfig(&quic.GMHandshakeConfig{Server: gmSrv}, cfg.IdleTimeout, maxStreams)

	udpAddr, err := net.ResolveUDPAddr("udp", cfg.Address)
	if err != nil {
		return nil, core.WrapError(core.ErrCodeTransport, "resolve address", err)
	}

	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, core.WrapError(core.ErrCodeTransport, "listen UDP", err)
	}

	ql, err := quic.Listen(udpConn, &tls.Config{}, quicCfg)
	if err != nil {
		_ = udpConn.Close() // #nosec G104 -- best-effort cleanup on error path; close error is subordinate to listen error
		return nil, core.WrapError(core.ErrCodeTransport, "listen QUIC", err)
	}

	return &Listener{listener: ql, conn: udpConn, config: cfg}, nil
}

// Conn 包装 QUIC 连接并跟踪 MBTA 流角色（首个流为 control，其余为 data）。
type Conn struct {
	QC             *quic.Conn // 底层 QUIC 连接
	RemoteAddr     net.Addr   // 对端地址
	controlClaimed bool
	controlMu      sync.Mutex
	authed         atomic.Bool
	// udpConn 是客户端 Dial 自建的本地 socket（服务端侧为 nil，由 Listener 持有）。
	// quic-go single-use Transport（createdConn=false）不负责关闭调用方 PacketConn——
	// 不持有引用会在每次 dial 泄漏 1 个 socket + 接收 goroutine（高频重连累积）。
	udpConn *net.UDPConn
}

// Close 关闭连接：QUIC 层优雅关闭后补关本地 UDP socket（幂等）。
// error code 1（非 0）："conn closed" 语义——0 = "no error" 会让同库对端把
// 正常关闭误判为无错误，影响重连分类（与本文件 Conn.CloseWithError 规约一致）。
func (c *Conn) Close() error {
	err := c.QC.CloseWithError(1, "conn closed")
	if c.udpConn != nil {
		_ = c.udpConn.Close() // #nosec G104 -- QUIC 关闭错误为主，socket 关闭尽力而为
	}
	return err
}

// Accept 等待并返回下一个 QUIC 连接（包装为 [Conn]，记录对端地址）。
func (l *Listener) Accept(ctx context.Context) (*Conn, error) {
	qc, err := l.listener.Accept(ctx)
	if err != nil {
		return nil, err
	}
	return &Conn{
		QC:         qc,
		RemoteAddr: qc.RemoteAddr(),
	}, nil
}

// StopAccepting 停止接受新连接，不影响已建立的连接——QUIC 的 established
// connection 与 listener 共享同一 UDP socket，此方法只关闭 listener 的接收侧。
// 停机排空顺序依赖它：在途批次的最终回执发出之后才允许 [Listener.Close]
// （后者关闭共享的 UDP socket）。
func (l *Listener) StopAccepting() error {
	return l.listener.Close()
}

// Close 关闭 listener 并释放底层 UDP socket（quic.Listener.Close 不关
// PacketConn，端口释放依赖此处显式关闭）。两层关闭错误合并返回——丢弃
// QUIC 层错误会让调用方误判完全释放。
//
// 注意：这会关闭该端口下的全部连接。优雅停机 MUST 先经 [Listener.StopAccepting]
// 等待在途连接收尾，最后才调用本方法（顺序由 binding.Server.Run 编排）。
func (l *Listener) Close() error {
	// quic.Listener.Close 不会关闭底层 PacketConn，需显式关闭 UDP socket 以释放端口。
	return errors.Join(l.listener.Close(), l.conn.Close())
}

// Addr 返回 listener 的监听地址。
func (l *Listener) Addr() net.Addr {
	return l.listener.Addr()
}

// OpenControlStream 打开 control stream（每个连接仅一次；必须先于
// OpenDataStream 调用）。
//
// 持锁检查 controlClaimed 并在解锁前置位，再 OpenStreamSync：消除检查与置位之间的 TOCTOU 窗口（控制流仅开一次，锁内调用无热路径竞争）。
func (c *Conn) OpenControlStream(ctx context.Context) (*quic.Stream, error) {
	c.controlMu.Lock()
	if c.controlClaimed {
		c.controlMu.Unlock()
		return nil, core.NewError(core.ErrCodeStream, "control stream already opened")
	}
	c.controlClaimed = true
	c.controlMu.Unlock()

	s, err := c.QC.OpenStreamSync(ctx)
	if err != nil {
		// OpenStreamSync 失败：回退 controlClaimed，允许重试。
		c.controlMu.Lock()
		c.controlClaimed = false
		c.controlMu.Unlock()
		return nil, core.WrapError(core.ErrCodeStream, "open control stream", err)
	}
	return s, nil
}

// AcceptStream 接受对端打开的下一个流并按到达顺序赋予角色：首个流为
// control，其余为 data（与 OpenControlStream 共享 controlClaimed 判定）。
func (c *Conn) AcceptStream(ctx context.Context) (*quic.Stream, string, error) {
	s, err := c.QC.AcceptStream(ctx)
	if err != nil {
		return nil, "", err
	}

	c.controlMu.Lock()
	defer c.controlMu.Unlock()

	if !c.controlClaimed {
		c.controlClaimed = true
		return s, core.StreamRoleControl, nil
	}
	return s, core.StreamRoleData, nil
}

// OpenDataStream 打开一条新的 data stream（认证未完成时拒绝；
// 门禁由 SetAuthed 控制）。
func (c *Conn) OpenDataStream(ctx context.Context) (*quic.Stream, error) {
	if !c.authed.Load() {
		return nil, core.NewError(core.ErrCodeStream, "cannot open data stream before auth")
	}
	return c.QC.OpenStreamSync(ctx)
}

// SetAuthed 标记连接是否已通过认证（OpenDataStream 的门禁依据）。
func (c *Conn) SetAuthed(authed bool) {
	c.authed.Store(authed)
}

// CloseWithError 以应用层 error code 关闭 QUIC 连接（code 0 表示 "no error"，
// 会误导对端；主动拆除建议用非零 code，参见 [Conn.Close]）。
func (c *Conn) CloseWithError(code quic.ApplicationErrorCode, reason string) error {
	return c.QC.CloseWithError(code, reason)
}

// Dial 建立到 MBTA 服务端的 GM QUIC 连接（RFC 8998，ALPN mbta/2；客户端
// 自建本地 UDP socket，
// 由返回的 [Conn] 持有并在 Close 时释放）。
func Dial(ctx context.Context, cfg TransportClientConfig) (*Conn, error) {
	gmCli, err := buildClientGMConfig(cfg.Credentials)
	if err != nil {
		return nil, err
	}
	quicCfg := buildQUICConfig(&quic.GMHandshakeConfig{Client: gmCli}, cfg.IdleTimeout, 0)

	udpAddr, err := net.ResolveUDPAddr("udp", cfg.Server)
	if err != nil {
		return nil, core.WrapError(core.ErrCodeTransport, "resolve address", err)
	}
	// 本地 socket 绑定 wildcard（nil addr → 双栈 socket）：固定 IPv4zero 会在对端为
	// IPv6（v6-only 域名 / [::1] 字面量）时于 Linux 上 WriteToUDP 报 EINVAL
	// （macOS 内核宽容纯属平台巧合）。双栈 socket 对 v4/v6 对端均可写。
	udpConn, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, core.WrapError(core.ErrCodeTransport, "listen UDP", err)
	}

	qc, err := quic.Dial(ctx, udpConn, udpAddr, &tls.Config{}, quicCfg)
	if err != nil {
		_ = udpConn.Close() // #nosec G104 -- best-effort cleanup on error path; close error is subordinate to dial error
		return nil, core.WrapError(core.ErrCodeTransport, "dial QUIC", err)
	}

	return &Conn{
		QC:         qc,
		RemoteAddr: qc.RemoteAddr(),
		udpConn:    udpConn, // Close 时补关（防泄漏，见 Conn 注释）
	}, nil
}
