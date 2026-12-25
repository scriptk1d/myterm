/**
 * @file snippets_builtins.go
 * @brief Comprehensive 108-item bilingual (Chinese & English) Quick Command & Macro catalog across 12 engineering categories,
 *        with live bilingual/single-language display formatting, cross-language search indexing, and non-destructive Vault upgrade merging.
 * @ingroup workbench
 */
package workbench

import (
	"fmt"
	"runtime"
	"strings"
	"sync"

	"myterm/pkg/opsprobe"
	"myterm/pkg/vault"
)

// BuiltInSnippetEntry defines one canonical built-in command snippet with full Chinese and English metadata.
type BuiltInSnippetEntry struct {
	ID         string
	FolderZH   string
	FolderEN   string
	LabelZH    string
	LabelEN    string
	Trigger    string
	DescZH     string
	DescEN     string
	Payload    string
	LineEnding string // "lf", "crlf", "cr", "none"
	AutoSend   bool
}

const (
	catSysZH, catSysEN     = "01 · 系统与性能排障", "01 · System & Performance"
	catNetZH, catNetEN     = "02 · 网络、端口与连通性", "02 · Network & Connectivity"
	catSecZH, catSecEN     = "03 · 防火墙、安全与审计", "03 · Security, Firewall & Audit"
	catLogZH, catLogEN     = "04 · 日志、服务与证书", "04 · Logs, Systemd & TLS"
	catProcZH, catProcEN   = "05 · 进程、内核与调优", "05 · Process, Sysctl & Tuning"
	catFileZH, catFileEN   = "06 · 文件检索与归档传输", "06 · Files, Disk & Archiving"
	catContZH, catContEN   = "07 · 容器、Docker 与 Podman", "07 · Containers (Docker & Podman)"
	catK8sZH, catK8sEN     = "08 · Kubernetes 集群排障", "08 · Kubernetes Operations"
	catWebZH, catWebEN     = "09 · Web 网关与反向代理", "09 · Web Servers & Reverse Proxy"
	catDevZH, catDevEN     = "10 · Git、终端复用与开发", "10 · Git, Multiplexer & Dev"
	catWinZH, catWinEN         = "11 · Windows PowerShell 运维", "11 · Windows PowerShell Admin"
	catEmbZH, catEmbEN         = "12 · 串口、U-Boot 与嵌入式", "12 · Serial, U-Boot & Embedded"
	catWinPeasZH, catWinPeasEN = "13 · Windows 安全与提权巡检 (PEASS)", "13 · Windows Security & PEASS Audit"
	catLinPeasZH, catLinPeasEN = "14 · Linux 安全与提权巡检 (PEASS)", "14 · Linux Security & PEASS Audit" 
)

// BuiltInSnippetEntries returns all 108 bilingual built-in engineering command snippets across 12 structured categories.
func BuiltInSnippetEntries() []BuiltInSnippetEntry {
	item := func(id, fZH, fEN, lZH, lEN, trig, dZH, dEN, pay string) BuiltInSnippetEntry {
		return BuiltInSnippetEntry{
			ID:         id,
			FolderZH:   fZH,
			FolderEN:   fEN,
			LabelZH:    lZH,
			LabelEN:    lEN,
			Trigger:    trig,
			DescZH:     dZH,
			DescEN:     dEN,
			Payload:    pay,
			LineEnding: "lf",
			AutoSend:   true,
		}
	}
	stage := func(id, fZH, fEN, lZH, lEN, trig, dZH, dEN, pay string) BuiltInSnippetEntry {
		e := item(id, fZH, fEN, lZH, lEN, trig, dZH, dEN, pay)
		e.AutoSend = false
		return e
	}
	crlfItem := func(id, fZH, fEN, lZH, lEN, trig, dZH, dEN, pay string) BuiltInSnippetEntry {
		e := item(id, fZH, fEN, lZH, lEN, trig, dZH, dEN, pay)
		e.LineEnding = "crlf"
		return e
	}

	return []BuiltInSnippetEntry{
		// =========================================================================
		// 01 - System & Performance (10)
		// =========================================================================
		item("qc-1", catSysZH, catSysEN,
			"系统内核与网卡概览", "Kernel, Uptime & NIC Overview", "sysinfo",
			"输出内核版本、运行时长与全部网卡 IP 摘要",
			"Print kernel version, system uptime, and all network interface IPs",
			"uname -a && uptime && (ip -br addr 2>/dev/null || ifconfig)"),
		item("qc-10", catSysZH, catSysEN,
			"CPU 占用前 15 进程", "Top 15 Processes by CPU", "topcpu",
			"按 CPU 使用率降序列出前 15 个活动进程",
			"List top 15 active processes sorted by CPU usage descending",
			"ps -eo pid,ppid,user,%cpu,%mem,etime,cmd --sort=-%cpu | head -n 16"),
		item("qc-11", catSysZH, catSysEN,
			"内存占用前 15 进程", "Top 15 Processes by Memory", "topmem",
			"按物理内存占用降序列出前 15 个进程及系统内存摘要",
			"Show system RAM summary and top 15 processes by RSS memory",
			"free -h && echo '---' && ps -eo pid,user,%mem,rss,cmd --sort=-%mem | head -n 16"),
		item("qc-12", catSysZH, catSysEN,
			"磁盘空间与 Inode 巡检", "Disk Capacity & Inode Check", "diskcheck",
			"排除虚拟文件系统，同时检查磁盘容量与 Inode 耗尽风险",
			"Check filesystem disk usage and inode exhaustion excluding tmpfs",
			"df -hT -x tmpfs -x devtmpfs && echo '--- Inodes ---' && df -i -x tmpfs -x devtmpfs"),
		item("qc-13", catSysZH, catSysEN,
			"内核 OOM 与硬件告警检查", "Kernel OOM & Hardware Errors", "dmesg-err",
			"筛选内核环形缓冲区中的 OOM、I/O 错误与异常告警",
			"Filter recent kernel ring buffer emergency, critical, and OOM errors",
			"dmesg -T --level=emerg,alert,crit,err 2>/dev/null | tail -n 40"),
		item("qc-14", catSysZH, catSysEN,
			"I/O 与上下文切换采样", "5s VMStat CPU & I/O Sampling", "vmstat5",
			"连续 5 次每秒采样系统进程阻塞、内存交换与 CPU 等待",
			"Sample runnable queue, swap activity, I/O wait, and context switches 5 times",
			"vmstat 1 5"),
		item("qc-37", catSysZH, catSysEN,
			"块设备磁盘读写延迟分析", "Block Disk IOPS & Await Latency", "iostat-x",
			"采集各磁盘设备队列深度、读写吞吐与平均 I/O 等待耗时",
			"Measure per-disk read/write throughput, queue depth, and await latency",
			"(command -v iostat >/dev/null && iostat -xz 1 3) || cat /proc/diskstats"),
		item("qc-38", catSysZH, catSysEN,
			"僵尸进程与父进程定位", "Locate Zombie Processes & Parents", "zombies",
			"检索所有处于 Z 状态的僵尸进程及其父进程 PID 与命令",
			"Find defunct zombie processes along with their parent PIDs",
			"ps -eo pid,ppid,stat,user,cmd | awk 'NR==1 || $3 ~ /^Z/'"),
		item("qc-39", catSysZH, catSysEN,
			"进程文件句柄数排行 Top 15", "Top 15 Processes by Open FDs", "openfiles",
			"排查 Too many open files 句柄泄漏，统计各进程打开句柄数",
			"Rank running processes by open file descriptor count in /proc",
			"for p in /proc/[0-9]*; do printf '%6d %s\\n' \"$(ls \"$p/fd\" 2>/dev/null | wc -l)\" \"$(tr '\\0' ' ' < \"$p/cmdline\" 2>/dev/null | cut -c1-70)\"; done 2>/dev/null | sort -nr | head -n 15"),
		item("qc-40", catSysZH, catSysEN,
			"主机硬件与发行版清单", "Hardware CPU/RAM & OS Inventory", "hwspec",
			"汇总操作系统版本、CPU 型号核数、物理内存总量与块设备树",
			"Summarize OS release, CPU model/cores, total RAM, and block devices",
			"(cat /etc/os-release 2>/dev/null | grep -E '^(PRETTY_NAME|VERSION)=' || uname -sr) && (lscpu 2>/dev/null | grep -E 'Model name|Socket|Thread|CPU\\(s\\):' || sysctl -n machdep.cpu.brand_string 2>/dev/null || true) && (lsblk -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT 2>/dev/null || df -h)"),

		// =========================================================================
		// 02 - Network & Connectivity (11)
		// =========================================================================
		item("qc-2", catNetZH, catNetEN,
			"监听端口与所属进程", "Listening Ports & Owning PIDs", "ports",
			"列出当前主机所有 TCP/UDP 监听端口及对应 PID",
			"List all listening TCP/UDP sockets and their owning processes",
			"ss -tulpn 2>/dev/null || netstat -tulpn"),
		item("qc-4", catNetZH, catNetEN,
			"TCP 端口连通性探测", "TCP Host:Port Reachability Probe", "ncprobe",
			"参数化探测目标主机与端口可达性",
			"Test TCP connectivity to a target host and port with 3s timeout",
			"nc -zv -w 3 {{host=127.0.0.1}} {{port=22}}"),
		item("qc-15", catNetZH, catNetEN,
			"指定端口占用反查", "Find Process Holding Port", "who-port",
			"快速定位占用指定端口号的进程详情与启动路径",
			"Identify exact PID and executable bound to a given TCP/UDP port",
			"ss -lptn 'sport = :{{port=8080}}' 2>/dev/null || lsof -nP -i :{{port=8080}}"),
		item("qc-16", catNetZH, catNetEN,
			"TCP 连接状态分布统计", "TCP Connection State Summary", "tcpstates",
			"汇总 ESTABLISHED / TIME_WAIT / CLOSE_WAIT 等连接数量",
			"Count TCP sockets grouped by state (ESTABLISHED, TIME_WAIT, CLOSE_WAIT)",
			"ss -tan | awk 'NR>1 {++s[$1]} END {for(k in s) printf \"%-16s %d\\n\", k, s[k]}' | sort -k2 -nr"),
		item("qc-17", catNetZH, catNetEN,
			"HTTP 接口耗时分解测试", "HTTP Timing Breakdown (DNS/TLS/TTFB)", "curl-time",
			"测量 DNS 解析、TCP 握手、TLS 握手与首字节响应耗时",
			"Measure DNS lookup, TCP connect, TLS handshake, TTFB, and total latency",
			"curl -o /dev/null -s -w 'HTTP:%{http_code}  DNS:%{time_namelookup}s  TCP:%{time_connect}s  TLS:%{time_appconnect}s  TTFB:%{time_starttransfer}s  Total:%{time_total}s\\n' {{url=https://127.0.0.1}}"),
		item("qc-18", catNetZH, catNetEN,
			"路由表与公网出口 IP", "Routing Table & Public Egress IP", "netroute",
			"显示本机默认网关路由表并查询当前公网出口 IP",
			"Display kernel routing table and query current external egress IP",
			"(ip route show 2>/dev/null || netstat -rn) && echo -n 'Public IP: ' && (curl -fsSL --max-time 3 https://ifconfig.me || echo 'N/A'); echo"),
		item("qc-41", catNetZH, catNetEN,
			"DNS 权威解析与记录查询", "DNS Record & Resolver Lookup", "dns-lookup",
			"查询指定域名的 A/AAAA/CNAME 解析结果与响应 DNS 服务器",
			"Query DNS records for a domain using dig, host, or nslookup",
			"(command -v dig >/dev/null && dig +noall +answer +stats {{domain=example.com}} {{record_type=A}}) || nslookup -type={{record_type=A}} {{domain=example.com}}"),
		item("qc-42", catNetZH, catNetEN,
			"路由跳数与丢包延迟追踪", "MTR / Traceroute Path Diagnostics", "mtr-route",
			"追踪到目标地址的每一跳路由延迟与丢包率",
			"Trace network hops, packet loss, and latency toward a target host",
			"(command -v mtr >/dev/null && mtr -rwzc 5 {{host=1.1.1.1}}) || traceroute -n -w 2 {{host=1.1.1.1}}"),
		item("qc-43", catNetZH, catNetEN,
			"局域网 ARP 邻居缓存表", "LAN ARP & Neighbor Cache", "arp-neigh",
			"查看二层局域网邻居 IP 与 MAC 地址可达状态",
			"Inspect L2 neighbor cache mapping local IPs to MAC addresses",
			"ip neigh show 2>/dev/null || arp -an"),
		item("qc-44", catNetZH, catNetEN,
			"网卡实时吞吐速率采样 (2s)", "Live NIC Throughput Sample (2s)", "nic-rate",
			"零第三方依赖计算指定网卡 2 秒内的实时 RX/TX 速率",
			"Compute live RX/TX KB/s on a network interface without extra tools",
			"awk '/:/ {gsub(/:/,\" \"); rx[$1]=$2; tx[$1]=$10} END {for(i in rx) print i, rx[i], tx[i]}' /proc/net/dev > /tmp/.myterm_net0 && sleep 2 && awk 'NR==FNR {r[$1]=$2; t[$1]=$3; next} /:/ {gsub(/:/,\" \"); if($1 in r) printf \"%-10s RX: %8.1f KB/s   TX: %8.1f KB/s\\n\", $1, ($2-r[$1])/2048, ($10-t[$1])/2048}' /tmp/.myterm_net0 /proc/net/dev; rm -f /tmp/.myterm_net0"),
		item("qc-45", catNetZH, catNetEN,
			"HTTP 响应头与重定向链检查", "Inspect HTTP Headers & Redirects", "curl-hdr",
			"跟踪完整 HTTP 301/302 跳转链并打印各跳响应头",
			"Follow HTTP redirects and dump response status and headers",
			"curl -sSL -D - -o /dev/null --max-time 8 {{url=https://example.com}}"),

		// =========================================================================
		// 03 - Security, Firewall & Audit (9)
		// =========================================================================
		item("qc-46", catSecZH, catSecEN,
			"主机防火墙生效规则巡检", "Active Host Firewall Rules Audit", "fw-status",
			"自动识别并输出 UFW、Firewalld、NFTables 或 IPTables 规则",
			"Inspect active UFW, Firewalld, nftables, or iptables ruleset",
			"(command -v ufw >/dev/null && sudo -n ufw status verbose) || (command -v firewall-cmd >/dev/null && sudo -n firewall-cmd --list-all) || (command -v nft >/dev/null && sudo -n nft list ruleset | head -n 60) || sudo -n iptables -S 2>/dev/null || echo 'Requires privilege or no host firewall utility found'"),
		item("qc-47", catSecZH, catSecEN,
			"SSH 服务端安全策略核查", "Audit Effective sshd Security Config", "sshd-audit",
			"检查 PermitRootLogin、密码认证、公钥认证与端口监听配置",
			"Verify critical sshd settings (PermitRootLogin, PasswordAuthentication, Pubkey)",
			"(sudo -n sshd -T 2>/dev/null || grep -Ev '^\\s*(#|$)' /etc/ssh/sshd_config 2>/dev/null) | grep -iE '^(port|permitrootlogin|passwordauthentication|pubkeyauthentication|allowusers|maxauthtries|x11forwarding)'"),
		item("qc-48", catSecZH, catSecEN,
			"特权账号与 Sudo 成员审计", "Audit UID-0 & Sudo Privileged Users", "sudo-audit",
			"核查系统中所有 UID=0 账号、可登录 Shell 用户与 sudo/wheel 组成员",
			"List UID-0 accounts, interactive login users, and sudo/wheel members",
			"echo '=== UID 0 ===' && awk -F: '$3==0 {print $1,$7}' /etc/passwd && echo '=== Login Shells ===' && grep -Ev '(/nologin|/false|/sync)$' /etc/passwd && echo '=== Sudo/Wheel ===' && getent group sudo wheel adm 2>/dev/null || true"),
		item("qc-49", catSecZH, catSecEN,
			"异常 SUID/SGID 特权文件扫描", "Scan SUID/SGID Privileged Binaries", "suid-scan",
			"扫描系统常用二进制目录中带 SUID/SGID 提权位的可执行文件",
			"List SUID and SGID executables across system binary paths",
			"find /usr/bin /usr/sbin /bin /sbin /usr/local/bin -xdev -type f \\( -perm -4000 -o -perm -2000 \\) -ls 2>/dev/null"),
		item("qc-50", catSecZH, catSecEN,
			"系统与用户定时任务清点", "Audit System & User Crontabs", "cron-audit",
			"汇总 /etc/crontab、/etc/cron.* 及当前用户计划任务",
			"Inspect /etc/crontab, /etc/cron.d, and current user crontab entries",
			"crontab -l 2>/dev/null || true; ls -la /etc/cron* 2>/dev/null; grep -vE '^\\s*(#|$)' /etc/crontab /etc/cron.d/* 2>/dev/null || true"),
		item("qc-51", catSecZH, catSecEN,
			"SSH 暴力破解来源 IP 统计", "Top Failed SSH Auth Source IPs", "ssh-bruteforce",
			"从认证日志统计近期失败次数最多的来源公网 IP",
			"Rank remote source IPs with the most failed SSH login attempts",
			"(journalctl -u ssh -u sshd --since '7 days ago' --no-pager 2>/dev/null || cat /var/log/auth.log /var/log/secure 2>/dev/null) | grep -i 'Failed password' | grep -oE '([0-9]{1,3}\\.){3}[0-9]{1,3}' | sort | uniq -c | sort -nr | head -n 15"),
		item("qc-52", catSecZH, catSecEN,
			"远端 TLS 协议与套件协商测试", "Probe Remote TLS Version & Cipher", "tls-cipher",
			"测试目标 HTTPS 端口实际协商的 TLS 版本与加密算法套件",
			"Inspect negotiated TLS protocol version and cipher suite on remote port",
			"echo | openssl s_client -servername {{host=example.com}} -connect {{host=example.com}}:{{port=443}} 2>/dev/null | grep -E '(Protocol|Cipher|Server public key|Verification)'"),
		item("qc-53", catSecZH, catSecEN,
			"文件 SHA-256 哈希校验计算", "Compute File SHA-256 Checksum", "sha256",
			"跨 Linux/macOS 计算指定发布包或二进制文件的 SHA-256 摘要",
			"Calculate SHA-256 digest of a file across Linux and macOS",
			"(command -v sha256sum >/dev/null && sha256sum {{file=./binary}}) || shasum -a 256 {{file=./binary}}"),
		stage("qc-54", catSecZH, catSecEN,
			"生成 Ed25519 高强度 SSH 密钥", "Stage Ed25519 SSH Keygen Command", "keygen-ed25519",
			"将 ssh-keygen Ed25519 密钥生成命令填入终端（不自动回车，便于确认路径）",
			"Stage an ssh-keygen Ed25519 key generation command without auto-executing",
			"ssh-keygen -t ed25519 -a 100 -C '{{comment=ops@myterm}}' -f ~/.ssh/{{key_name=id_ed25519_ops}}"),

		// =========================================================================
		// 04 - Logs, Systemd & TLS (9)
		// =========================================================================
		item("qc-3", catLogZH, catLogEN,
			"最近 50 条系统日志", "Last 50 Systemd Journal Entries", "jlog",
			"无分页输出最近 Systemd Journal 系统日志",
			"Print the most recent 50 systemd journal entries without paging",
			"journalctl -n 50 --no-pager"),
		item("qc-19", catLogZH, catLogEN,
			"实时追踪指定服务日志", "Follow Systemd Unit Logs Live", "jfollow",
			"持续追踪某个 Systemd 服务单元的最新输出",
			"Tail and follow live logs for a systemd unit",
			"journalctl -u {{service=sshd}} -n 100 -f"),
		item("qc-20", catLogZH, catLogEN,
			"排查启动失败的系统服务", "List Failed Systemd Units", "failed-svc",
			"列出所有处于 failed 状态的 Systemd 服务单元",
			"Display all systemd units currently in failed state",
			"systemctl --failed --no-pager"),
		item("qc-21", catLogZH, catLogEN,
			"远端 HTTPS 证书到期检测", "Check Remote HTTPS Cert Expiry", "tls-exp",
			"连接远端 TLS 端口并打印证书颁发者及起止有效期",
			"Connect to remote TLS endpoint and print subject, issuer, and validity dates",
			"echo | openssl s_client -servername {{host=example.com}} -connect {{host=example.com}}:{{port=443}} 2>/dev/null | openssl x509 -noout -subject -issuer -dates"),
		item("qc-22", catLogZH, catLogEN,
			"最近登录与 SSH 失败审计", "Recent Logins & Auth Failure Audit", "auth-audit",
			"查看最近登录成功会话及近期认证失败记录",
			"Show last 10 logins and recent 24h SSH authentication failures",
			"last -a -n 10 && (journalctl -u ssh -u sshd --since '24 hours ago' --no-pager 2>/dev/null | grep -iE 'failed|invalid' | tail -n 15 || true)"),
		item("qc-55", catLogZH, catLogEN,
			"Systemd 定时器触发排期表", "List Active Systemd Timers", "svc-timers",
			"查看所有 Systemd Timer 上次执行时间与下次触发倒计时",
			"Show next/last trigger timestamps for all active systemd timers",
			"systemctl list-timers --all --no-pager"),
		item("qc-56", catLogZH, catLogEN,
			"系统启动最慢服务耗时排行", "Systemd Boot Time Blame Top 20", "boot-blame",
			"分析系统开机阶段耗时最长的 20 个服务单元",
			"Analyze system boot duration and top 20 slowest startup units",
			"systemd-analyze && systemd-analyze blame --no-pager | head -n 20"),
		item("qc-57", catLogZH, catLogEN,
			"本地 PEM/CRT 证书文件解析", "Inspect Local X.509 Cert File", "cert-file",
			"读取本地证书文件的 SAN 域名列表、指纹与过期时间",
			"Parse subject, SANs, SHA-256 fingerprint, and expiry of a local certificate file",
			"openssl x509 -in {{cert_path=/etc/ssl/certs/ssl-cert-snakeoil.pem}} -noout -subject -issuer -dates -ext subjectAltName -fingerprint -sha256"),
		item("qc-58", catLogZH, catLogEN,
			"最近 1 小时系统严重错误日志", "Last 1h Priority Error Journal", "jerr-1h",
			"筛选过去 1 小时内所有优先级为 err 及以上的系统故障日志",
			"Show systemd journal entries at error priority or higher from the last hour",
			"journalctl -p err..emerg --since '1 hour ago' --no-pager"),

		// =========================================================================
		// 05 - Process, Sysctl & Tuning (8)
		// =========================================================================
		item("qc-59", catProcZH, catProcEN,
			"指定 PID 工作目录与打开连接", "Inspect PID CWD, Exe & Sockets", "pid-info",
			"深入核查目标进程的可执行路径、当前目录、启动参数与网络连接",
			"Inspect executable symlink, working directory, cmdline, and open sockets of a PID",
			"ls -l /proc/{{pid=1}}/exe /proc/{{pid=1}}/cwd 2>/dev/null; echo -n 'CMD: '; tr '\\0' ' ' < /proc/{{pid=1}}/cmdline 2>/dev/null; echo; ss -tupn 2>/dev/null | grep 'pid={{pid=1}},' || true"),
		item("qc-60", catProcZH, catProcEN,
			"查看运行中进程 ulimit 配额", "Check Running Process /proc Limits", "pid-limits",
			"读取指定 PID 实际生效的 Max open files / Max processes 内核限制",
			"Display effective kernel resource limits (/proc/PID/limits) for a running process",
			"cat /proc/{{pid=1}}/limits"),
		item("qc-61", catProcZH, catProcEN,
			"网络内核栈与 BBR 拥塞参数核查", "Inspect TCP Stack & BBR Sysctls", "sysctl-net",
			"检查 somaxconn、SYN 队列、TIME_WAIT 复用、端口范围与拥塞算法",
			"Print key Linux TCP/IP tuning and congestion control sysctl parameters",
			"sysctl net.ipv4.tcp_congestion_control net.core.default_qdisc net.core.somaxconn net.ipv4.tcp_max_syn_backlog net.ipv4.ip_local_port_range net.ipv4.tcp_tw_reuse net.ipv4.tcp_fin_timeout 2>/dev/null"),
		item("qc-62", catProcZH, catProcEN,
			"排查已删除未释放空间的幽灵文件", "Find Deleted Files Held Open (Disk Leak)", "deleted-open",
			"当 df 满但 du 很小时，定位仍持有已删除大文件句柄的进程",
			"Identify processes holding open file descriptors to unlinked/deleted files",
			"(command -v lsof >/dev/null && lsof -nP +L1 2>/dev/null | head -n 30) || ls -l /proc/[0-9]*/fd/* 2>/dev/null | grep '(deleted)' | head -n 30"),
		item("qc-63", catProcZH, catProcEN,
			"进程内部高 CPU 线程分解", "Per-Thread CPU Breakdown for PID", "pid-threads",
			"列出目标进程内部 CPU 占用最高的 20 个线程 (TID) 及绑定核心",
			"List top 20 threads (TIDs) inside a process sorted by CPU percentage",
			"ps -Lp {{pid=1}} -o pid,tid,psr,pcpu,stat,comm --sort=-pcpu | head -n 21"),
		item("qc-64", catProcZH, catProcEN,
			"Swap 交换分区占用进程排行", "Top Swap-Consuming Processes", "swap-top",
			"扫描 /proc/*/status 找出实际消耗 Swap 最多的前 15 个进程",
			"Rank top 15 processes consuming swap space via /proc/*/status VmSwap",
			"awk '/^Pid:/{pid=$2} /^Name:/{name=$2} /^VmSwap:/{if($2>0) printf \"%8.1f MB  PID=%-7s %s\\n\", $2/1024, pid, name}' /proc/[0-9]*/status 2>/dev/null | sort -nr | head -n 15"),
		item("qc-65", catProcZH, catProcEN,
			"内存 PageCache 与 Slab 结构细分", "Detailed Meminfo & Slab Breakdown", "mem-detail",
			"输出物理内存活跃页、脏页回写缓冲与内核 Slab 占用明细",
			"Inspect Active/Inactive PageCache, Dirty writeback buffers, and Slab usage",
			"grep -E '^(MemTotal|MemFree|MemAvailable|Buffers|Cached|Dirty|Writeback|AnonPages|Mapped|Shmem|Slab|SReclaimable|SUnreclaim|HugePages_Total):' /proc/meminfo"),
		item("qc-66", catProcZH, catProcEN,
			"系统时钟与 NTP 同步偏移核查", "Clock Timezone & NTP Sync Status", "ntp-status",
			"检查分布式节点时钟是否完成 NTP 同步及硬件 RTC 状态",
			"Check system timezone, NTP synchronization state, and chrony/timesyncd offset",
			"timedatectl status 2>/dev/null || date; (command -v chronyc >/dev/null && chronyc tracking) || true"),

		// =========================================================================
		// 06 - Files, Disk & Archiving (9)
		// =========================================================================
		item("qc-23", catFileZH, catFileEN,
			"目录体积排行 Top 15", "Top 15 Largest Subdirectories", "du-top",
			"统计指定路径下一级子目录与大文件的磁盘占用排行",
			"Rank immediate subdirectories and files by disk consumption",
			"du -xh --max-depth=1 {{dir=.}} 2>/dev/null | sort -hr | head -n 15"),
		item("qc-24", catFileZH, catFileEN,
			"查找超过 100MB 的大文件", "Find Large Files (>100 MB)", "find-large",
			"在目标目录下快速定位超过阈值的大文件并按体积排序",
			"Find files larger than threshold MB on the same filesystem sorted by size",
			"find {{dir=/var/log}} -xdev -type f -size +{{size_mb=100}}M -exec ls -lh {} + 2>/dev/null | sort -k5 -hr | head -n 20"),
		item("qc-25", catFileZH, catFileEN,
			"代码与配置全文递归检索", "Recursive Text Search (Ignore .git)", "rg-text",
			"忽略二进制与 .git 目录，递归搜索关键字并显示行号",
			"Search text recursively with line numbers excluding .git and node_modules",
			"(command -v rg >/dev/null && rg -n --max-count 50 '{{keyword=ERROR}}' {{dir=.}}) || grep -rnI --exclude-dir=.git --exclude-dir=node_modules '{{keyword=ERROR}}' {{dir=.}} | head -n 50"),
		item("qc-26", catFileZH, catFileEN,
			"打包压缩目录为带时间戳 tar.gz", "Create Timestamped .tar.gz Backup", "tgz-pack",
			"将指定目录打包压缩并附带日期后缀，便于归档备份或通过 SFTP 下载",
			"Compress target folder into a timestamped .tar.gz archive",
			"tar -czvf {{archive_name=backup}}_$(date +%Y%m%d_%H%M).tar.gz {{target_dir=./config}}"),
		item("qc-27", catFileZH, catFileEN,
			"查找最近 60 分钟内修改文件", "Find Recently Modified Files (60m)", "find-recent",
			"排查近期刚发生变更的配置或日志文件",
			"Locate files modified within the last N minutes",
			"find {{dir=.}} -type f -mmin -{{minutes=60}} -ls 2>/dev/null | head -n 30"),
		item("qc-67", catFileZH, catFileEN,
			"解压 .tar.gz 归档到目标目录", "Extract .tar.gz Archive Safely", "tgz-extract",
			"自动创建目标目录并将 tar.gz 压缩包解压至该目录",
			"Create destination folder if needed and extract a .tar.gz archive into it",
			"mkdir -p {{dest_dir=./extracted}} && tar -xzvf {{archive=./backup.tar.gz}} -C {{dest_dir=./extracted}}"),
		stage("qc-68", catFileZH, catFileEN,
			"Rsync 断点续传与进度目录同步", "Stage Resumable Rsync Copy", "rsync-sync",
			"填入带断点续传 (-P) 与归档权限保留的 rsync 同步命令（确认路径后回车）",
			"Stage a resumable rsync archive copy command with progress indicator",
			"rsync -avhP {{src_dir=./data/}} {{dest_dir=/backup/data/}}"),
		item("qc-69", catFileZH, catFileEN,
			"JSON 文件语法校验与美化输出", "Validate & Pretty-Print JSON File", "json-fmt",
			"优先使用 jq，自动回退 Python3 json.tool 格式化输出 JSON 文件",
			"Format and validate JSON using jq with python3 -m json.tool fallback",
			"(command -v jq >/dev/null && jq . {{json_file=./config.json}}) || python3 -m json.tool {{json_file=./config.json}}"),
		item("qc-70", catFileZH, catFileEN,
			"排查全局可写 (0777) 风险路径", "Find World-Writable Files & Folders", "perm-777",
			"检查指定目录下所有其他用户可写的文件（排除软链接）",
			"Audit world-writable files in a directory tree that may pose security risks",
			"find {{dir=.}} -xdev -type f -perm -0002 -ls 2>/dev/null | head -n 40"),

		// =========================================================================
		// 07 - Containers (Docker & Podman) (9)
		// =========================================================================
		item("qc-5", catContZH, catContEN,
			"容器实时 CPU / 内存资源快照", "Container Resource Usage Snapshot", "cstats",
			"单次采样 Docker 或 Podman 全部运行中容器的 CPU/内存/IO",
			"One-shot CPU, memory, network, and block I/O snapshot across running containers",
			"(command -v podman >/dev/null && podman stats --no-stream) || docker stats --no-stream"),
		item("qc-28", catContZH, catContEN,
			"容器运行状态与端口映射表", "List All Containers & Port Mappings", "cps",
			"对齐格式化输出所有容器名称、镜像、状态与监听端口",
			"Formatted table of all containers, images, statuses, and exposed ports",
			"((command -v podman >/dev/null && podman ps -a) || docker ps -a) --format 'table {{.Names}}\\t{{.Image}}\\t{{.Status}}\\t{{.Ports}}'"),
		item("qc-29", catContZH, catContEN,
			"进入运行中容器交互终端", "Exec Interactive Shell in Container", "cexec",
			"自动兼容 bash / sh 进入目标容器内部排查问题",
			"Open an interactive bash or sh shell inside a running container",
			"docker exec -it {{container=app}} sh -c 'exec $(command -v bash || echo sh)'"),
		item("qc-30", catContZH, catContEN,
			"实时追踪容器最近 200 行日志", "Tail & Follow Container Logs (200L)", "clogs",
			"带时间戳实时跟踪指定容器的标准输出与错误流",
			"Follow container stdout/stderr with timestamps starting from last 200 lines",
			"docker logs --tail 200 -ft {{container=app}}"),
		item("qc-71", catContZH, catContEN,
			"导出所有容器内网 IP 与网络模式", "Dump Container Internal IPs & Networks", "cip",
			"批量提取全部运行中容器的名称及其网桥内网 IPv4 地址",
			"Print each running container name alongside its bridge/overlay IP addresses",
			"docker inspect -f '{{.Name}}  ->  {{range $k,$v := .NetworkSettings.Networks}}{{$k}}:{{$v.IPAddress}} {{end}}' $(docker ps -q) 2>/dev/null | sed 's#^/##'"),
		item("qc-72", catContZH, catContEN,
			"容器镜像、数据卷与缓存空间分析", "Container Disk Usage Breakdown (df)", "cdisk",
			"统计容器镜像层、挂载卷与 BuildKit 缓存占用的磁盘体积",
			"Show disk space consumed by images, containers, local volumes, and build cache",
			"(command -v podman >/dev/null && podman system df -v) || docker system df -v"),
		item("qc-73", catContZH, catContEN,
			"Docker Compose 服务状态与异常巡检", "Docker Compose Stack Status", "compose-ps",
			"查看当前目录下 Compose 编排栈各容器健康状态与端口",
			"Inspect service status and health checks for the current Docker Compose project",
			"docker compose ps -a"),
		item("qc-74", catContZH, catContEN,
			"只读清点已退出容器与悬空镜像", "List Exited Containers & Dangling Images", "cstopped",
			"安全只读列出可清理的已停止容器与 `<none>` 悬空镜像（不执行删除）",
			"Safely preview exited containers and dangling images before any cleanup",
			"echo '=== Exited Containers ===' && docker ps -a -f status=exited -f status=dead && echo '=== Dangling Images ===' && docker images -f dangling=true"),
		item("qc-75", catContZH, catContEN,
			"核查容器目录挂载点与重启策略", "Inspect Container Mounts & RestartCount", "cmounts",
			"查看指定容器的重启策略、累计崩溃重启次数及宿主机目录挂载映射",
			"Check restart policy, crash restart count, and volume bind mounts of a container",
			"docker inspect -f 'Status={{.State.Status}} RestartCount={{.RestartCount}} OOMKilled={{.State.OOMKilled}} Policy={{.HostConfig.RestartPolicy.Name}}{{printf \"\\n\"}}Mounts:{{range .Mounts}}{{printf \"\\n  %s -> %s (%s, rw=%v)\" .Source .Destination .Type .RW}}{{end}}' {{container=app}}"),

		// =========================================================================
		// 08 - Kubernetes Operations (9)
		// =========================================================================
		item("qc-31", catK8sZH, catK8sEN,
			"K8s 全集群异常 Pod 巡检", "Cluster-Wide Non-Running Pods", "kpods-bad",
			"筛选所有命名空间中非 Running / Succeeded 状态的异常 Pod",
			"List pods across all namespaces that are neither Running nor Succeeded",
			"kubectl get pods -A --field-selector=status.phase!=Running,status.phase!=Succeeded -o wide"),
		item("qc-76", catK8sZH, catK8sEN,
			"K8s 节点就绪状态与内核运行时概览", "K8s Nodes Readiness, IPs & Runtime", "knodes",
			"输出全部 K8s 节点的 Ready 状态、内网 IP、内核版本与容器运行时",
			"Show all cluster nodes with internal IPs, OS image, kernel, and container runtime",
			"kubectl get nodes -o wide"),
		item("qc-77", catK8sZH, catK8sEN,
			"K8s 最近集群告警事件追踪", "Recent K8s Warning Events (Sorted)", "kevents",
			"按最后发生时间排序列出全集群 Warning 级别异常调度/探针事件",
			"List cluster-wide Warning events sorted chronologically by lastTimestamp",
			"kubectl get events -A --field-selector type=Warning --sort-by='.lastTimestamp' | tail -n 35"),
		item("qc-78", catK8sZH, catK8sEN,
			"K8s 节点与高负载 Pod 资源排行", "Top K8s Nodes & CPU-Heavy Pods", "ktop",
			"基于 metrics-server 查看各节点负载与全集群 CPU 最高的前 20 个 Pod",
			"Show node CPU/RAM utilization and top 20 CPU-consuming pods cluster-wide",
			"kubectl top nodes && echo '--- Top Pods ---' && kubectl top pods -A --sort-by=cpu | head -n 21"),
		item("qc-79", catK8sZH, catK8sEN,
			"实时追踪 K8s Pod 容器日志", "Tail & Follow K8s Pod Logs", "klogs",
			"实时查看指定命名空间与 Pod 的最近 150 行标准输出日志",
			"Stream the last 150 log lines of a Kubernetes pod in the target namespace",
			"kubectl logs -n {{namespace=default}} {{pod=my-app-0}} --all-containers=true --tail=150 -f"),
		item("qc-80", catK8sZH, catK8sEN,
			"进入 K8s Pod 交互式排查终端", "Exec Interactive Shell in K8s Pod", "kexec",
			"在目标命名空间的 Pod 内打开交互式 bash 或 sh 终端",
			"Launch an interactive bash or sh session inside a Kubernetes pod",
			"kubectl exec -it -n {{namespace=default}} {{pod=my-app-0}} -- sh -c 'exec $(command -v bash || echo sh)'"),
		item("qc-81", catK8sZH, catK8sEN,
			"K8s Service 与后端 Endpoints 核查", "Verify K8s Services & Endpoints", "ksvc",
			"对比指定命名空间下的 Service 端口与实际挂载的就绪 Pod Endpoint",
			"List Services alongside their resolved backing pod Endpoints in a namespace",
			"kubectl get svc,endpoints -n {{namespace=default}} -o wide"),
		item("qc-82", catK8sZH, catK8sEN,
			"Deployment 滚动发布状态与历史版本", "Deployment Rollout Status & History", "krollout",
			"查看指定 Deployment 当前滚动升级进度及历史 Revision 记录",
			"Inspect rollout status and revision history of a Kubernetes Deployment",
			"kubectl rollout status deployment/{{deploy=my-app}} -n {{namespace=default}} --timeout=5s; kubectl rollout history deployment/{{deploy=my-app}} -n {{namespace=default}}"),
		item("qc-83", catK8sZH, catK8sEN,
			"查看 Kubeconfig 集群上下文列表", "List Kubeconfig Contexts & Current", "kctx",
			"查看当前激活的 Kubernetes 集群上下文与所有可用 Context",
			"Display active Kubernetes context and all configured kubeconfig contexts",
			"kubectl config get-contexts"),

		// =========================================================================
		// 09 - Web Servers & Reverse Proxy (8)
		// =========================================================================
		item("qc-84", catWebZH, catWebEN,
			"Nginx 配置语法自检与虚拟主机清单", "Test Nginx Config & Virtual Hosts", "nginx-check",
			"运行 nginx -t 校验语法并列出所有已配置的 server_name 域名",
			"Validate Nginx configuration syntax and list active server_name directives",
			"sudo -n nginx -t && (sudo -n nginx -T 2>/dev/null | grep -E '^\\s*(server_name|listen)\\s+' | head -n 40 || true)"),
		item("qc-85", catWebZH, catWebEN,
			"访问日志请求量 Top 20 客户端 IP", "Top 20 Client IPs in Access Log", "log-topip",
			"统计近期 Web 访问日志中请求最密集的前 20 个来源 IP",
			"Count top 20 client IP addresses from the last 20,000 web access log lines",
			"tail -n 20000 {{access_log=/var/log/nginx/access.log}} | awk '{print $1}' | sort | uniq -c | sort -nr | head -n 20"),
		item("qc-86", catWebZH, catWebEN,
			"提取访问日志最近 5xx 服务端异常", "Extract Recent HTTP 5xx Log Requests", "log-5xx",
			"从 Nginx/Apache 访问日志中筛选状态码为 500/502/503/504 的异常请求",
			"Filter recent HTTP 5xx server error entries from an Nginx/Common access log",
			"tail -n 10000 {{access_log=/var/log/nginx/access.log}} | awk '$9 ~ /^5[0-9][0-9]$/ {print $4, $9, $7, $1}' | tail -n 30"),
		item("qc-87", catWebZH, catWebEN,
			"反向代理服务状态巡检 (Nginx/Caddy/HAProxy)", "Check Reverse Proxy Daemon Status", "proxy-svc",
			"一键核查主流反向代理与网关系统服务的运行健康状态",
			"Check systemd status of nginx, caddy, haproxy, or envoy reverse proxies",
			"systemctl status nginx caddy haproxy envoy --no-pager 2>/dev/null | grep -E '(●|×|Loaded:|Active:|Main PID:)' || true"),
		item("qc-88", catWebZH, catWebEN,
			"HTTP 接口 10 次连续响应延迟抽样", "10-Sample Sequential Endpoint Latency", "http-sample10",
			"对目标接口发起 10 次轻量串行请求，观察状态码抖动与延迟毛刺",
			"Run 10 sequential lightweight requests printing status code and latency per sample",
			"for i in 1 2 3 4 5 6 7 8 9 10; do curl -o /dev/null -s -w \"#%02d  HTTP:%{http_code}  TTFB:%{time_starttransfer}s  Total:%{time_total}s\\n\" {{url=http://127.0.0.1:8080/healthz}} | awk -v n=\"$i\" '{sub(/#00/, sprintf(\"#%02d\", n)); print}'; done"),
		item("qc-89", catWebZH, catWebEN,
			"读取远端 TCP 服务握手 Banner", "Grab Remote TCP Protocol Banner", "tcp-banner",
			"连接远端端口读取首包协议标识（适用于 SSH / SMTP / HTTP 服务核验）",
			"Read initial server greeting banner from a TCP service port with 3s timeout",
			"(printf '\\r\\n' | nc -w 3 {{host=127.0.0.1}} {{port=22}}) | head -n 5"),
		item("qc-90", catWebZH, catWebEN,
			"模拟浏览器 CORS OPTIONS 预检请求", "Simulate Browser CORS Preflight", "cors-test",
			"发送带 Origin 与 Access-Control-Request-Method 的跨域预检测试",
			"Send an HTTP OPTIONS preflight request and inspect Access-Control-Allow-* headers",
			"curl -sS -D - -o /dev/null -X OPTIONS -H 'Origin: {{origin=https://app.example.com}}' -H 'Access-Control-Request-Method: {{method=POST}}' {{url=https://api.example.com/v1}}"),
		item("qc-91", catWebZH, catWebEN,
			"打印远端 HTTPS 完整证书信任链", "Dump Full Remote TLS Cert Chain", "tls-chain",
			"展示服务端返回的每一级服务器证书与中间 CA 证书链详情",
			"Display every certificate level in the remote server's presented TLS chain",
			"echo | openssl s_client -showcerts -servername {{host=example.com}} -connect {{host=example.com}}:{{port=443}} 2>/dev/null | grep -E '^[[:space:]]*[0-9]+ s:|i:|Verify return code:'"),

		// =========================================================================
		// 10 - Git, Multiplexer & Dev (9)
		// =========================================================================
		item("qc-35", catDevZH, catDevEN,
			"Git 分支拓扑与工作区状态", "Git Status & Commit Graph (15)", "ggraph",
			"紧凑图形化展示最近 15 次提交拓扑与当前工作区变更",
			"Show concise branch status alongside an ASCII graph of the last 15 commits",
			"git status -sb && echo '---' && git log --oneline --graph --decorate -n 15"),
		item("qc-36", catDevZH, catDevEN,
			"Python 临时静态目录 HTTP 服务", "Start Python Read-Only HTTP Server", "pyhttp",
			"在远端服务器快速拉起单行只读 HTTP 目录浏览服务",
			"Serve current directory over HTTP using Python's built-in http.server",
			"python3 -m http.server {{port=8000}} --bind {{bind=127.0.0.1}}"),
		item("qc-92", catDevZH, catDevEN,
			"Git 未提交变更统计与最近提交详情", "Git Working Diff Stat & Last Commit", "gdiff",
			"汇总工作区与暂存区代码行数增删统计及 HEAD 提交摘要",
			"Display unstaged/staged diff statistics and the latest commit summary",
			"git diff --stat && git diff --cached --stat && echo '--- HEAD ---' && git log -1 --stat"),
		item("qc-93", catDevZH, catDevEN,
			"Git 分支按最后提交时间倒序列表", "List Git Branches by Recent Commit", "gbranches",
			"按提交活跃度倒序列出最近更新的 20 个本地与远程跟踪分支",
			"List top 20 local and remote-tracking branches sorted by committerdate",
			"git for-each-ref --sort=-committerdate refs/heads/ refs/remotes/ --format='%(committerdate:short)  %(authorname)  %(refname:short)' | head -n 20"),
		item("qc-94", catDevZH, catDevEN,
			"Git Stash 暂存栈列表与改动预览", "List Git Stashes & Latest Diff Stat", "gstash",
			"查看所有 git stash 暂存记录并预览栈顶第一条暂存的文件变更",
			"List all stashed working-tree snapshots and preview stash@{0} file stats",
			"git stash list && (git stash show --stat stash@{0} 2>/dev/null || true)"),
		item("qc-95", catDevZH, catDevEN,
			"PATH 环境变量分行与工具链版本巡检", "Print $PATH Lines & Toolchain Versions", "dev-env",
			"逐行清晰打印 $PATH 顺序并检测 Go / Python / Node / GCC / Git 版本",
			"Print $PATH entries one per line and check installed compiler/runtime versions",
			"echo \"$PATH\" | tr ':' '\\n' && echo '--- Toolchains ---' && for c in git go python3 node rustc gcc docker kubectl; do command -v $c >/dev/null && printf '%-10s %s\\n' \"$c:\" \"$($c --version 2>&1 | head -n 1)\"; done"),
		stage("qc-96", catDevZH, catDevEN,
			"生成 OpenSSH 本地端口转发命令模板", "Stage OpenSSH -L Port Forward Command", "ssh-fwd-cmd",
			"在终端填入标准 ssh -NT -L 本地端口转发命令（确认参数后执行）",
			"Stage a background-free ssh -NT -L port-forward command in the prompt",
			"ssh -NT -o ExitOnForwardFailure=yes -L 127.0.0.1:{{local_port=8080}}:{{remote_target=127.0.0.1:8080}} {{ssh_host=user@host}}"),
		item("qc-97", catDevZH, catDevEN,
			"复用或新建持久化 Tmux 会话", "Attach or Create Persistent Tmux Session", "tmux-ops",
			"若目标 tmux 会话已存在则直接接管，否则自动新建，防止断网中断长任务",
			"Attach to an existing named tmux session or create it if absent",
			"tmux ls 2>/dev/null || true; tmux new-session -As {{session=ops}}"),
		item("qc-98", catDevZH, catDevEN,
			"查看或恢复后台 GNU Screen 会话", "List or Reattach GNU Screen Session", "screen-ops",
			"列出当前用户所有后台 screen 会话，或按名称恢复/创建会话",
			"List active GNU screen sessions and reattach or create a named session",
			"screen -ls || true; screen -DR {{session=ops}}"),

		// =========================================================================
		// 11 - Windows PowerShell Admin (8)
		// =========================================================================
		item("qc-32", catWinZH, catWinEN,
			"Win 监听端口与所属进程名反查", "Windows Listening TCP Ports & Processes", "ps-ports",
			"PowerShell 列出所有 Listen 状态 TCP 端口及对应进程名称",
			"List all listening TCP ports in Windows with PID and ProcessName",
			"Get-NetTCPConnection -State Listen | Select-Object LocalAddress,LocalPort,OwningProcess,@{N='Process';E={(Get-Process -Id $_.OwningProcess -EA SilentlyContinue).ProcessName}} | Sort-Object LocalPort | Format-Table -AutoSize"),
		item("qc-33", catWinZH, catWinEN,
			"Win 进程内存与 CPU 占用 Top 12", "Windows Top 12 Processes by RAM", "ps-top",
			"PowerShell 按工作集内存与 CPU 时间排序前 12 个进程",
			"Show top 12 Windows processes sorted by working-set memory in MB",
			"Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 12 Id,ProcessName,CPU,@{N='MemMB';E={[math]::Round($_.WorkingSet64/1MB,1)}} | Format-Table -AutoSize"),
		item("qc-34", catWinZH, catWinEN,
			"Win 最近系统严重错误事件日志", "Recent Windows Critical/Error Events", "ps-errlog",
			"查询 Windows System 日志中最近 20 条错误与严重告警",
			"Query the 20 most recent Critical and Error events from Windows System log",
			"Get-WinEvent -FilterHashtable @{LogName='System';Level=1,2} -MaxEvents 20 | Select-Object TimeCreated,Id,ProviderName,Message | Format-Table -Wrap"),
		item("qc-99", catWinZH, catWinEN,
			"Win 应自启但异常停止的服务排查", "Find Stopped Auto-Start Win Services", "ps-stopped-svc",
			"筛选所有启动类型为 Automatic 但当前未处于 Running 状态的服务",
			"List Windows services configured for Automatic startup that are not running",
			"Get-CimInstance Win32_Service | Where-Object { $_.StartMode -eq 'Auto' -and $_.State -ne 'Running' } | Select-Object Name,DisplayName,State,ExitCode | Format-Table -AutoSize"),
		item("qc-100", catWinZH, catWinEN,
			"Win 各磁盘分区容量与剩余率汇总", "Windows Disk Volumes Capacity & Free %", "ps-disks",
			"计算 Windows 所有固定磁盘分区的总容量、剩余 GB 与可用百分比",
			"Report total GB, free GB, and free percentage across local Windows volumes",
			"Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Select-Object DeviceID,VolumeName,@{N='TotalGB';E={[math]::Round($_.Size/1GB,1)}},@{N='FreeGB';E={[math]::Round($_.FreeSpace/1GB,1)}},@{N='FreePct';E={[math]::Round(($_.FreeSpace/$_.Size)*100,1)}} | Format-Table -AutoSize"),
		item("qc-101", catWinZH, catWinEN,
			"Win Test-NetConnection 端口路由探测", "PowerShell TCP Port & Route Test", "ps-tnc",
			"使用 PowerShell 原生 Test-NetConnection 检测远端端口与路由可达性",
			"Test TCP port reachability and source address selection via Test-NetConnection",
			"Test-NetConnection -ComputerName {{host=127.0.0.1}} -Port {{port=443}} -InformationLevel Detailed"),
		item("qc-102", catWinZH, catWinEN,
			"Win 防火墙各网络配置文件状态核查", "Check Windows Firewall Profile Status", "ps-fw",
			"查看 Domain / Private / Public 三类 Windows 防火墙启用与默认动作",
			"Inspect Domain, Private, and Public Windows Defender Firewall profile states",
			"Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction | Format-Table -AutoSize"),
		item("qc-103", catWinZH, catWinEN,
			"Win 系统版本、运行时长与近期补丁", "Windows OS Build, Uptime & Hotfixes", "ps-sysinfo",
			"输出 Windows 版本号、上次启动时间与最近安装的 10 个 KB 补丁",
			"Display Windows build version, last boot time, and 10 latest installed hotfixes",
			"$os=Get-CimInstance Win32_OperatingSystem; [PSCustomObject]@{Caption=$os.Caption;Version=$os.Version;LastBoot=$os.LastBootUpTime;Uptime=((Get-Date)-$os.LastBootUpTime).ToString('dd\\.hh\\:mm\\:ss')}; Get-HotFix | Sort-Object InstalledOn -Descending -EA SilentlyContinue | Select-Object -First 10 HotFixID,Description,InstalledOn | Format-Table -AutoSize"),

		// =========================================================================
		// 12 - Serial, U-Boot & Embedded (9)
		// =========================================================================
		crlfItem("qc-6", catEmbZH, catEmbEN,
			"AT 固件版本与信号质量查询", "AT Firmware & CSQ Signal Query", "atinfo",
			"蜂窝/无线模组固件版本与 CSQ 信号强度查询 (CRLF)",
			"Query cellular modem firmware revision and CSQ RSSI signal quality (CRLF)",
			"AT+GMR;+CSQ"),
		crlfItem("qc-104", catEmbZH, catEmbEN,
			"AT SIM 卡状态与运营商驻网查询", "AT SIM PIN, Operator & LTE Reg", "at-netreg",
			"检查蜂窝模组 SIM 卡在位状态、当前注册运营商与 EPS 驻网状态 (CRLF)",
			"Check SIM readiness, active mobile operator, and LTE/EPS registration (CRLF)",
			"AT+CPIN?;+COPS?;+CEREG?"),
		crlfItem("qc-105", catEmbZH, catEmbEN,
			"AT APN 配置与蜂窝数据 IP 查询", "AT PDP Context APN & Assigned IP", "at-ip",
			"读取模组 PDP 上下文 APN 参数及已分配的蜂窝网 IP 地址 (CRLF)",
			"Read configured PDP context APNs and assigned cellular IP addresses (CRLF)",
			"AT+CGDCONT?;+CGPADDR"),
		item("qc-7", catEmbZH, catEmbEN,
			"U-Boot 打印全部引导环境变量", "U-Boot Print Boot Environment", "uboot-env",
			"通过调试串口输出当前 U-Boot 引导参数表",
			"Dump all U-Boot environment variables over the serial console",
			"printenv"),
		stage("qc-106", catEmbZH, catEmbEN,
			"U-Boot TFTP 加载内核镜像到内存", "Stage U-Boot TFTP Kernel Load", "uboot-tftp",
			"设置 TFTP 服务端 IP 并将内核镜像下载到指定物理内存地址（确认地址后回车）",
			"Stage U-Boot serverip and tftpboot command to load kernel image into RAM",
			"setenv serverip {{server_ip=192.168.1.100}}; setenv ipaddr {{board_ip=192.168.1.50}}; tftpboot {{load_addr=0x82000000}} {{image=Image}}"),
		item("qc-107", catEmbZH, catEmbEN,
			"U-Boot 枚举 MMC / eMMC 分区表", "U-Boot List MMC/eMMC Partitions", "uboot-mmc",
			"扫描板载 SD 卡与 eMMC 控制器并打印分区结构",
			"List available MMC controllers, select target device, and print partition map",
			"mmc list; mmc dev {{dev=0}}; mmc info; mmc part"),
		item("qc-108", catEmbZH, catEmbEN,
			"U-Boot 物理内存十六进制字读取", "U-Boot Memory Display (32-bit Words)", "uboot-md",
			"在 U-Boot 下按 32-bit 字读取指定寄存器或 DDR 地址区段",
			"Dump 32-bit words from a physical memory or peripheral register address in U-Boot",
			"md.l {{addr=0x80000000}} {{words=0x20}}"),
		item("qc-109", catEmbZH, catEmbEN,
			"嵌入式 Linux 串口/USB/I2C/SPI 总线清点", "List Embedded UART, USB, I2C & SPI", "emb-buses",
			"列出板载 ttyS/ttyUSB/ttyACM 串口及 I2C、SPI、GPIO 控制器设备节点",
			"Enumerate onboard UART TTYs, USB devices, I2C buses, SPI nodes, and GPIO chips",
			"ls -l /dev/ttyS* /dev/ttyAMA* /dev/ttyUSB* /dev/ttyACM* /dev/i2c-* /dev/spidev* /dev/gpiochip* 2>/dev/null || true; (command -v lsusb >/dev/null && lsusb) || true"),
		item("qc-110", catEmbZH, catEmbEN,
			"嵌入式 Flash MTD 分区与只读挂载核查", "Inspect Embedded MTD Flash & Mounts", "emb-mtd",
			"读取嵌入式板卡 /proc/mtd Flash 分区布局与当前根文件系统读写挂载属性",
			"Inspect /proc/mtd flash partition layout and active filesystem mount flags",
			"cat /proc/mtd 2>/dev/null || true; echo '--- Mounts ---'; cat /proc/mounts"),

		// =========================================================================
		// Expanded Windows PowerShell Operations (6)
		// =========================================================================
		crlfItem("qc-111", catWinZH, catWinEN,
			"PowerShell 监听端口关联进程与完整路径", "Listening TCP/UDP Ports with PID & Exe Path", "ps-listen-exe",
			"关联列出 Windows 所有 TCP 监听端口对应的 PID、进程名与可执行文件完整磁盘路径",
			"Join listening TCP sockets with owning PID, process name, and full executable path",
			`Get-NetTCPConnection -State Listen | Select-Object LocalAddress,LocalPort,OwningProcess,@{N='Process';E={(Get-Process -Id $_.OwningProcess -EA SilentlyContinue).ProcessName}},@{N='Path';E={(Get-Process -Id $_.OwningProcess -EA SilentlyContinue).Path}} | Sort-Object LocalPort | Format-Table -AutoSize`),
		crlfItem("qc-112", catWinZH, catWinEN,
			"Windows 补丁热修复与系统内部版本核查", "Windows Hotfixes, OS Build & Boot Time", "ps-hotfix",
			"汇总 Windows 版本号、内核构建号、上次启动时间与最近安装的 KB 安全补丁",
			"Summarize Windows OS build, last boot timestamp, and recent installed KB hotfixes",
			`Get-ComputerInfo -Property WindowsProductName,WindowsVersion,OsBuildNumber,OsLastBootUpTime; Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 20 HotFixID,Description,InstalledOn | Format-Table -AutoSize`),
		crlfItem("qc-113", catWinZH, catWinEN,
			"SMB 共享目录、权限与活动会话清单", "Active SMB Shares, Permissions & Sessions", "ps-smb",
			"列出当前主机开放的所有 SMB 共享路径、访问授权及已建立的远程客户端会话",
			"List active SMB network shares, share access permissions, and connected SMB sessions",
			`Get-SmbShare | Select-Object Name,Path,Description | Format-Table -AutoSize; Get-SmbSession | Select-Object ClientComputerName,ClientUserName,NumOpens | Format-Table -AutoSize`),
		crlfItem("qc-114", catWinZH, catWinEN,
			"Windows 防火墙配置档与入站放行规则", "Firewall Profiles & Inbound Allow Rules", "ps-fw-rules",
			"查看域/专用/公用防火墙启用状态，并列出前 30 条已启用的入站放行规则",
			"Check Domain/Private/Public firewall profile state and enabled inbound allow rules",
			`Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction | Format-Table -AutoSize; Get-NetFirewallRule -Enabled True -Direction Inbound -Action Allow | Select-Object -First 30 DisplayName,Profile | Format-Table -AutoSize`),
		crlfItem("qc-115", catWinZH, catWinEN,
			"开机自启注册表项与非微软计划任务", "Startup Autorun Keys & Custom Scheduled Tasks", "ps-startup",
			"排查 HKLM/HKCU Run 自启动注册表键值及所有第三方自定义计划任务",
			"Audit HKLM/HKCU Run autorun registry entries and non-Microsoft scheduled tasks",
			`Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run','HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -EA SilentlyContinue; Get-ScheduledTask | Where-Object {$_.TaskPath -notlike '\Microsoft*'} | Select-Object TaskName,TaskPath,State | Format-Table -AutoSize`),
		crlfItem("qc-116", catWinZH, catWinEN,
			"WSL 发行版、Hyper-V 虚机与虚拟交换机清点", "WSL Distros, Hyper-V VMs & Virtual Switches", "ps-wsl-hv",
			"一键枚举本机安装的 WSL 子系统状态以及 Hyper-V 虚拟机与虚拟交换机拓扑",
			"Inventory installed WSL distributions alongside Hyper-V VMs and virtual switches",
			`wsl.exe -l -v 2>$null; Get-VM -EA SilentlyContinue | Select-Object Name,State,CPUUsage,MemoryAssigned | Format-Table -AutoSize; Get-VMSwitch -EA SilentlyContinue | Select-Object Name,SwitchType,NetAdapterInterfaceDescription | Format-Table -AutoSize`),

		// =========================================================================
		// 13 - Windows Security & PEASS Audit (winPEAS-inspired, 8)
		// =========================================================================
		crlfItem("qc-117", catWinPeasZH, catWinPeasEN,
			"当前令牌特权与组权限深度审计 (whoami /all)", "Token Privileges & Integrity Audit (winPEAS)", "wp-privs",
			"检查当前账户 SID、完整性级别与 SeImpersonate/SeDebug/SeBackup 等高危令牌特权",
			"Inspect current token SID, integrity level, local groups, and SeImpersonate/SeDebug privileges",
			`whoami /all`),
		crlfItem("qc-118", catWinPeasZH, catWinPeasEN,
			"未加引号且含空格的服务路径排查", "Unquoted Service Binary Paths Audit (winPEAS)", "wp-unquoted",
			"按 PEASS-ng 规则扫描非 System32 目录下含空格且未包裹双引号的自动启动 Windows 服务路径",
			"Scan Win32_Service for unquoted binary paths containing spaces outside Windows System32",
			`Get-CimInstance Win32_Service | Where-Object { $_.PathName -and $_.PathName -notmatch '^"' -and $_.PathName -notmatch '^C:\\Windows\\' -and ($_.PathName -split '\.exe')[0] -match ' ' } | Select-Object Name,StartMode,StartName,State,PathName | Format-Table -Wrap -AutoSize`),
		crlfItem("qc-119", catWinPeasZH, catWinPeasEN,
			"非系统目录第三方服务及运行账户核查", "Third-Party Services & Service Accounts (winPEAS)", "wp-services",
			`列举所有可执行文件位于 C:\Windows 之外的第三方服务及其启动权限账户与路径 ACL`,
			"Enumerate non-Windows service binaries, execution accounts, and binary directory ACLs",
			`Get-CimInstance Win32_Service | Where-Object { $_.PathName -and $_.PathName -notmatch 'C:\\Windows' } | Select-Object Name,State,StartMode,StartName,PathName | Format-Table -AutoSize`),
		crlfItem("qc-120", catWinPeasZH, catWinPeasEN,
			"AlwaysInstallElevated / UAC / LAPS / LSA 策略审计", "AlwaysInstallElevated, UAC, LAPS & LSA Audit", "wp-uac-msi",
			"检测 MSI 提权安装策略、UAC Token 过滤、LAPS 本地管理员密码托管与 LSASS RunAsPPL 保护状态",
			"Check AlwaysInstallElevated MSI keys, UAC LocalAccountTokenFilterPolicy, LAPS, and LSASS PPL",
			`foreach ($p in @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer','HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System','HKLM:\SYSTEM\CurrentControlSet\Control\Lsa')) { Write-Output "=== $p ==="; Get-ItemProperty $p -EA SilentlyContinue | Select-Object AlwaysInstallElevated,EnableLUA,ConsentPromptBehaviorAdmin,LocalAccountTokenFilterPolicy,RunAsPPL,AdmPwdEnabled }`),
		crlfItem("qc-121", catWinPeasZH, catWinPeasEN,
			"凭据管理器、PSReadLine 历史与无人值守配置巡检", "Saved Credentials, PS History & Unattend XML", "wp-creds",
			"检查 cmdkey 已保存凭据、PowerShell 历史命令文件位置及残留的 Unattend/Sysprep 部署文件",
			"Audit cmdkey stored credentials, PSReadLine history file, and leftover Unattend/Sysprep XMLs",
			`cmdkey /list; $h=(Get-PSReadLineOption -EA SilentlyContinue).HistorySavePath; if ($h -and (Test-Path $h)) { Get-Item $h | Select-Object FullName,Length,LastWriteTime }; Get-ChildItem C:\Windows\Panther,C:\Windows\System32\Sysprep -Include *unattend*.xml,*sysprep*.xml -Recurse -EA SilentlyContinue | Select-Object FullName,LastWriteTime`),
		crlfItem("qc-122", catWinPeasZH, catWinPeasEN,
			"Windows Defender 防护状态与排除白名单审计", "Defender Status & Exclusion Paths (winPEAS)", "wp-defender",
			"读取 Defender 实时监控/篡改保护开关以及配置的路径、进程与扩展名扫描排除项",
			"Inspect Windows Defender real-time/tamper protection status and configured scan exclusions",
			`Get-MpComputerStatus -EA SilentlyContinue | Select-Object AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,IsTamperProtected; Get-MpPreference -EA SilentlyContinue | Select-Object ExclusionPath,ExclusionProcess,ExclusionExtension`),
		crlfItem("qc-123", catWinPeasZH, catWinPeasEN,
			`本机命名管道清单枚举 (\\.\pipe\)`, "Enumerate Local Named Pipes (winPEAS)", "wp-pipes",
			`列出当前 Windows 主机暴露的全部命名管道端点以排查 IPC 服务攻击面`,
			`List active Windows named pipe endpoints under \\.\pipe\ for IPC service auditing`,
			`Get-ChildItem \\.\pipe\ -EA SilentlyContinue | Select-Object Name,Length | Sort-Object Name | Format-Table -AutoSize`),
		crlfItem("qc-124", catWinPeasZH, catWinPeasEN,
			"在线登录会话与安全日志 4625 失败登录审计", "Logged-On Sessions & Event 4625 Failed Logons", "wp-logons",
			"列出当前交互/RDP 会话并检索最近 15 条 Windows 安全日志中的登录失败记录 (EventID 4625)",
			"Show active user/RDP sessions and recent Security Event ID 4625 failed logon attempts",
			`quser 2>$null; Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625} -MaxEvents 15 -EA SilentlyContinue | Select-Object TimeCreated,Id,Message | Format-Table -Wrap`),

		// =========================================================================
		// 14 - Linux Security & PEASS Audit (linPEAS-inspired, 8)
		// =========================================================================
		item("qc-125", catLinPeasZH, catLinPeasEN,
			"SUID / SGID 特权文件与 POSIX Capabilities 扫描", "SUID/SGID Binaries & File Capabilities (linPEAS)", "lp-suid-cap",
			"按 linPEAS 核心规则枚举全盘 SUID/SGID 可执行文件以及拥有 cap_setuid/cap_net_raw 等能力的文件",
			"Enumerate all SUID/SGID binaries and files granted elevated POSIX capabilities via getcap",
			`echo '=== SUID/SGID ==='; find / -perm /6000 -type f -exec ls -ld {} + 2>/dev/null; echo '=== File Capabilities ==='; (command -v getcap >/dev/null && getcap -r / 2>/dev/null) || true`),
		item("qc-126", catLinPeasZH, catLinPeasEN,
			"Sudo 免密规则、Polkit 与关键账户文件权限核查", "Sudo Rules, Polkit & Account File Permissions", "lp-sudo-pk",
			"非交互检测 sudo -n -l 免密权限、pkexec SUID 状态以及 /etc/passwd、/etc/shadow、/etc/sudoers 写权限",
			"Check non-interactive sudo -n -l rules, pkexec SUID bit, and /etc/passwd & /etc/shadow permissions",
			`id; sudo -n -l 2>/dev/null || echo 'sudo requires password or unavailable'; ls -la /etc/passwd /etc/shadow /etc/sudoers /etc/sudoers.d /usr/bin/pkexec 2>/dev/null`),
		item("qc-127", catLinPeasZH, catLinPeasEN,
			"可写 Systemd 服务单元、定时任务与 PATH 目录审计", "Writable Systemd Units, Cron & PATH Audit", "lp-cron-unit",
			"查找当前用户可写的 systemd service/timer 文件、cron 脚本或可劫持的 PATH 目录",
			"Locate current-user writable systemd units, cron directories, and writable PATH directories",
			`echo '=== Writable Systemd Units ==='; find /etc/systemd/system /lib/systemd/system /usr/lib/systemd/system -writable -ls 2>/dev/null; echo '=== Cron ==='; ls -la /etc/cron* /var/spool/cron/crontabs 2>/dev/null; echo '=== Writable PATH Dirs ==='; IFS=:; for d in $PATH; do [ -w "$d" ] && ls -ld "$d"; done`),
		item("qc-128", catLinPeasZH, catLinPeasEN,
			"容器逃逸面、Docker Socket 与 CapEff 权限位核查", "Container Escape Surface, Docker Sock & CapEff", "lp-container",
			"检查当前环境容器特征、CapEff 特权掩码、挂载的 docker.sock/containerd.sock 与宿主设备节点",
			"Inspect container markers, CapEff capability bitmask, mounted docker/containerd sockets, and /dev disks",
			`grep -E '^(CapInh|CapPrm|CapEff|CapBnd|NoNewPrivs|Seccomp):' /proc/self/status 2>/dev/null; ls -la /.dockerenv /run/.containerenv /var/run/docker.sock /run/containerd/containerd.sock 2>/dev/null; cat /proc/1/cgroup 2>/dev/null | head -n 10`),
		item("qc-129", catLinPeasZH, catLinPeasEN,
			"无 ps/ss/netstat 纯 /proc 进程与监听端口枚举", "Pure /proc Process & Socket Scan (Zero ps/ss)", "lp-proc-net",
			"在极简容器或嵌入式 Linux 无 ps/ss/netstat 时，直接通过 /proc 枚举全部进程与 TCP 监听端口(0A)",
			"Enumerate running processes and TCP LISTEN sockets (state 0A) purely via /proc without ps or ss",
			`echo '=== /proc Processes ==='; for p in /proc/[0-9]*; do [ -r "$p/comm" ] && printf 'PID %-6s %-18s %s\n' "${p#/proc/}" "$(cat "$p/comm" 2>/dev/null)" "$(tr '\0' ' ' < "$p/cmdline" 2>/dev/null | cut -c1-70)"; done; echo '=== /proc/net/tcp LISTEN (0A) ==='; awk '$4 == "0A" {print "local_hex=" $2 " uid=" $8 " inode=" $10}' /proc/net/tcp /proc/net/tcp6 2>/dev/null`),
		item("qc-130", catLinPeasZH, catLinPeasEN,
			"SSH 私钥、Agent 套接字与历史敏感文件巡检", "SSH Keys, Agent Sockets & History Files Audit", "lp-ssh-keys",
			"定位可读的 SSH 私钥/authorized_keys、活动 ssh-agent 转发套接字与 shell 历史记录文件",
			"Locate accessible SSH keys, active ssh-agent Unix sockets, and shell history files",
			`find /home /root /etc/ssh /tmp -maxdepth 3 \( -name 'id_rsa*' -o -name 'id_ed25519*' -o -name 'authorized_keys' -o -name 'agent.*' -o -name '*_history' \) -ls 2>/dev/null`),
		item("qc-131", catLinPeasZH, catLinPeasEN,
			"Linux 内核安全加固基线 (ASLR/AppArmor/SELinux/BPF)", "Kernel Hardening Baseline (ASLR, LSM, Ptrace, BPF)", "lp-kernel-sec",
			"核查内核版本、ASLR 随机化、ptrace_scope、dmesg_restrict、非特权 BPF/UserNS 与 SELinux/AppArmor 状态",
			"Audit kernel version, ASLR, yama ptrace_scope, unprivileged BPF/userns, and AppArmor/SELinux status",
			`uname -a; for k in randomize_va_space kptr_restrict dmesg_restrict unprivileged_bpf_disabled unprivileged_userns_clone yama/ptrace_scope; do [ -r "/proc/sys/kernel/$k" ] && printf '%-32s = %s\n' "$k" "$(cat "/proc/sys/kernel/$k")"; done; (sestatus 2>/dev/null || aa-status 2>/dev/null || cat /sys/kernel/security/lsm 2>/dev/null || true)`),
		item("qc-132", catLinPeasZH, catLinPeasEN,
			"环境变量凭据与云主机 IMDS 元数据可达性检测", "Env Secrets & Cloud Metadata IMDS Check (linPEAS)", "lp-env-cloud",
			"筛查当前环境变量中的 Token/Key 字样，并非破坏性探测 169.254.169.254 云元数据端点是否未开启 IMDSv2 防护",
			"Filter environment variables for secret keywords and probe 169.254.169.254 IMDSv1 exposure",
			`env | grep -Ei 'key|token|secret|pass|pwd|aws|kube|proxy' || true; (command -v curl >/dev/null && curl -s -m 1 -o /dev/null -w 'IMDS 169.254.169.254 HTTP=%{http_code}\n' http://169.254.169.254/latest/meta-data/) || true`),

	}
}

var (
	builtInIndexOnce     sync.Once
	builtInByIDMap       map[string]BuiltInSnippetEntry
	builtInFolderZH2EN   map[string]string
	builtInFolderEN2ZH   map[string]string
	legacyBuiltInFolders map[string]string
)

func ensureBuiltInSnippetIndex() {
	builtInIndexOnce.Do(func() {
		entries := BuiltInSnippetEntries()
		builtInByIDMap = make(map[string]BuiltInSnippetEntry, len(entries))
		builtInFolderZH2EN = make(map[string]string, 16)
		builtInFolderEN2ZH = make(map[string]string, 16)
		for _, e := range entries {
			builtInByIDMap[e.ID] = e
			builtInFolderZH2EN[e.FolderZH] = e.FolderEN
			builtInFolderEN2ZH[e.FolderEN] = e.FolderZH
		}
		// Map pre-v1.17 built-in folder names cleanly to the 12-category hierarchy
		legacyBuiltInFolders = map[string]string{
			"系统与网络诊断":         catSysZH,
			"系统与性能排障":         catSysZH,
			"网络、端口与连通性":       catNetZH,
			"日志、服务与证书":        catLogZH,
			"文件检索与归档传输":       catFileZH,
			"容器与虚拟化":          catContZH,
			"容器与 K8s 运维":      catContZH,
			"Windows PowerShell 运维":              catWinZH,
			"Git 与开发调试":                    catDevZH,
			"串口与嵌入式调试":                     catEmbZH,
			"串口、嵌入式与工业总线":                  catEmbZH,
			"13 · 多云与边缘运维":                 catContZH,
			"14 · 企业与开发者云":                 catDevZH,
			"14 · 企业与开发者云 (Azure · 阿里云 · 腾讯云)": catDevZH,
		}
	})
}

// IsBuiltInSnippetFolder reports whether folderPath belongs to one of the 12 built-in categories.
func IsBuiltInSnippetFolder(folderPath string) bool {
	ensureBuiltInSnippetIndex()
	norm := NormalizeFolderPath(folderPath)
	if norm == "" {
		return false
	}
	root := norm
	if slash := strings.IndexByte(norm, '/'); slash >= 0 {
		root = norm[:slash]
	}
	if _, ok := builtInFolderZH2EN[root]; ok {
		return true
	}
	if _, ok := builtInFolderEN2ZH[root]; ok {
		return true
	}
	if _, ok := legacyBuiltInFolders[root]; ok {
		return true
	}
	if strings.HasPrefix(root, "13 · 多云") || strings.HasPrefix(root, "14 · 企业与开发者云") {
		return true
	}
	return false
}

// DefaultCollapsedBuiltInSnippetFolders returns the initial collapsed-folder map keeping custom user folders
// and Category 01 open at first glance while keeping Categories 02..12 neatly folded until clicked or searched.
func DefaultCollapsedBuiltInSnippetFolders() map[string]bool {
	return map[string]bool{
		catNetZH:  true,
		catSecZH:  true,
		catLogZH:  true,
		catProcZH: true,
		catFileZH: true,
		catContZH: true,
		catK8sZH:  true,
		catWebZH:  true,
		catDevZH:  true,
		catWinZH:     true,
		catEmbZH:     true,
		catWinPeasZH: true,
		catLinPeasZH: true,
	}
}

// LookupBuiltInSnippet returns the canonical bilingual metadata for a built-in snippet ID (`qc-*`).
func LookupBuiltInSnippet(id string) (BuiltInSnippetEntry, bool) {
	ensureBuiltInSnippetIndex()
	e, ok := builtInByIDMap[id]
	return e, ok
}

// BuiltInQuickCommandCatalog returns all 108 built-in QuickCommands ready for Vault initialization and merging.
func BuiltInQuickCommandCatalog() []vault.QuickCommand {
	entries := BuiltInSnippetEntries()
	out := make([]vault.QuickCommand, 0, len(entries))
	for _, e := range entries {
		eol := e.LineEnding
		if eol == "" {
			eol = "lf"
		}
		out = append(out, vault.QuickCommand{
			ID:          e.ID,
			Label:       e.LabelZH,
			Folder:      e.FolderZH,
			Trigger:     e.Trigger,
			Description: e.DescZH,
			Payload:     e.Payload,
			IsHex:       false,
			AppendLF:    eol != "none",
			LineEnding:  eol,
			AutoSend:    boolPtr(e.AutoSend),
		})
	}
	return out
}

func stripCategoryNumberPrefix(s string) string {
	if idx := strings.Index(s, " · "); idx >= 0 && idx <= 4 {
		return s[idx+len(" · "):]
	}
	return s
}

// SnippetDisplayFolder formats a snippet folder path in Bilingual ("ZH + EN"), English, or Chinese mode
// while leaving user-created custom folder names untouched.
func SnippetDisplayFolder(folderPath, locale string, bilingual bool) string {
	ensureBuiltInSnippetIndex()
	norm := NormalizeFolderPath(folderPath)
	if norm == "" {
		return ""
	}
	parts := strings.Split(norm, "/")
	for i, seg := range parts {
		if migrated, isLegacy := legacyBuiltInFolders[seg]; isLegacy {
			seg = migrated
		}
		if en, ok := builtInFolderZH2EN[seg]; ok {
			if bilingual {
				parts[i] = seg + " · " + stripCategoryNumberPrefix(en)
			} else if strings.HasPrefix(strings.ToLower(locale), "en") {
				parts[i] = en
			} else {
				parts[i] = seg
			}
		} else if zh, ok := builtInFolderEN2ZH[seg]; ok {
			if bilingual {
				parts[i] = zh + " · " + stripCategoryNumberPrefix(seg)
			} else if strings.HasPrefix(strings.ToLower(locale), "en") {
				parts[i] = seg
			} else {
				parts[i] = zh
			}
		}
	}
	return strings.Join(parts, "/")
}

func isUneditedBuiltInLabel(cur string, e BuiltInSnippetEntry) bool {
	trimmed := strings.TrimSpace(cur)
	if trimmed == "" || trimmed == e.LabelZH || trimmed == e.LabelEN || trimmed == e.LabelZH+" · "+e.LabelEN || trimmed == e.LabelZH+" / "+e.LabelEN {
		return true
	}
	return false
}

func isUneditedBuiltInDesc(cur string, e BuiltInSnippetEntry) bool {
	trimmed := strings.TrimSpace(cur)
	if trimmed == "" || trimmed == e.DescZH || trimmed == e.DescEN || trimmed == e.DescZH+"\n"+e.DescEN || trimmed == e.DescZH+" · "+e.DescEN {
		return true
	}
	return false
}

// SnippetDisplayLabel formats a snippet's display title in Bilingual ("ZH + EN"), English, or Chinese mode,
// strictly preserving any custom user rename.
func SnippetDisplayLabel(qc vault.QuickCommand, locale string, bilingual bool) string {
	if e, ok := LookupBuiltInSnippet(qc.ID); ok && isUneditedBuiltInLabel(qc.Label, e) {
		if bilingual {
			return e.LabelZH + " · " + e.LabelEN
		}
		if strings.HasPrefix(strings.ToLower(locale), "en") {
			return e.LabelEN
		}
		return e.LabelZH
	}
	return qc.Label
}

// SnippetDisplayDescription formats a snippet's description in Bilingual, English, or Chinese mode,
// strictly preserving any custom user description edit.
func SnippetDisplayDescription(qc vault.QuickCommand, locale string, bilingual bool) string {
	if e, ok := LookupBuiltInSnippet(qc.ID); ok && isUneditedBuiltInDesc(qc.Description, e) {
		if bilingual {
			return e.DescZH + " | " + e.DescEN
		}
		if strings.HasPrefix(strings.ToLower(locale), "en") {
			return e.DescEN
		}
		return e.DescZH
	}
	return qc.Description
}

// SnippetMatchesBilingualQuery performs cross-language matching across BOTH Chinese and English labels,
// descriptions, folder names, `/trigger` aliases, and command payloads regardless of current UI language!
func SnippetMatchesBilingualQuery(qc vault.QuickCommand, rawQuery string) bool {
	q := strings.ToLower(strings.TrimSpace(rawQuery))
	if q == "" {
		return true
	}
	qTrig := strings.TrimPrefix(q, "/")
	if strings.Contains(strings.ToLower(qc.Label), q) ||
		strings.Contains(strings.ToLower(qc.Payload), q) ||
		strings.Contains(strings.ToLower(qc.Description), q) ||
		strings.Contains(strings.ToLower(qc.Folder), q) ||
		(qc.Trigger != "" && strings.Contains(strings.ToLower(qc.Trigger), qTrig)) {
		return true
	}
	if e, ok := LookupBuiltInSnippet(qc.ID); ok {
		if strings.Contains(strings.ToLower(e.LabelZH), q) ||
			strings.Contains(strings.ToLower(e.LabelEN), q) ||
			strings.Contains(strings.ToLower(e.DescZH), q) ||
			strings.Contains(strings.ToLower(e.DescEN), q) ||
			strings.Contains(strings.ToLower(e.FolderZH), q) ||
			strings.Contains(strings.ToLower(e.FolderEN), q) {
			return true
		}
	}
	ensureBuiltInSnippetIndex()
	normF := NormalizeFolderPath(qc.Folder)
	if enF, ok := builtInFolderZH2EN[normF]; ok && strings.Contains(strings.ToLower(enF), q) {
		return true
	}
	if zhF, ok := builtInFolderEN2ZH[normF]; ok && strings.Contains(strings.ToLower(zhF), q) {
		return true
	}
	return false
}

// IsSnippetBilingualEnabled reports reactively whether side-by-side Chinese+English snippet display is enabled.
func (a *AppState) IsSnippetBilingualEnabled() bool {
	if a == nil || a.Settings == nil || a.Settings.SnippetBilingual == nil {
		return true
	}
	return a.Settings.SnippetBilingual.Get()
}

// IsSnippetBilingualEnabledPeek is the non-tracking variant of IsSnippetBilingualEnabled.
func (a *AppState) IsSnippetBilingualEnabledPeek() bool {
	if a == nil || a.Settings == nil || a.Settings.SnippetBilingual == nil {
		return true
	}
	return a.Settings.SnippetBilingual.Peek()
}

// ToggleSnippetBilingualMode switches between side-by-side Chinese+English display (`ZH/EN`) and single-language mode.
func (a *AppState) ToggleSnippetBilingualMode() {
	if a == nil || a.Settings == nil || a.Settings.SnippetBilingual == nil {
		return
	}
	a.Settings.SnippetBilingual.Update(func(v bool) bool { return !v })
	_ = a.SaveVault()
}

// FormatSnippetFolderDisplay formats a folder path reactively according to active UI locale and bilingual mode.
func (a *AppState) FormatSnippetFolderDisplay(folderPath string) string {
	if a == nil {
		return SnippetDisplayFolder(folderPath, "zh-CN", true)
	}
	return SnippetDisplayFolder(folderPath, a.Locale.Get(), a.IsSnippetBilingualEnabled())
}

// FormatSnippetFolderDisplayPeek is the non-tracking variant of FormatSnippetFolderDisplay.
func (a *AppState) FormatSnippetFolderDisplayPeek(folderPath string) string {
	if a == nil {
		return SnippetDisplayFolder(folderPath, "zh-CN", true)
	}
	return SnippetDisplayFolder(folderPath, a.Locale.Peek(), a.IsSnippetBilingualEnabledPeek())
}

// FormatSnippetLabelDisplay formats a snippet label reactively according to active UI locale and bilingual mode.
func (a *AppState) FormatSnippetLabelDisplay(qc vault.QuickCommand) string {
	if a == nil {
		return SnippetDisplayLabel(qc, "zh-CN", true)
	}
	return SnippetDisplayLabel(qc, a.Locale.Get(), a.IsSnippetBilingualEnabled())
}

// FormatSnippetLabelDisplayPeek is the non-tracking variant of FormatSnippetLabelDisplay.
func (a *AppState) FormatSnippetLabelDisplayPeek(qc vault.QuickCommand) string {
	if a == nil {
		return SnippetDisplayLabel(qc, "zh-CN", true)
	}
	return SnippetDisplayLabel(qc, a.Locale.Peek(), a.IsSnippetBilingualEnabledPeek())
}

// FormatSnippetDescDisplay formats a snippet description reactively according to active UI locale and bilingual mode.
func (a *AppState) FormatSnippetDescDisplay(qc vault.QuickCommand) string {
	if a == nil {
		return SnippetDisplayDescription(qc, "zh-CN", true)
	}
	return SnippetDisplayDescription(qc, a.Locale.Get(), a.IsSnippetBilingualEnabled())
}

// FormatSnippetDescDisplayPeek is the non-tracking variant of FormatSnippetDescDisplay.
func (a *AppState) FormatSnippetDescDisplayPeek(qc vault.QuickCommand) string {
	if a == nil {
		return SnippetDisplayDescription(qc, "zh-CN", true)
	}
	return SnippetDisplayDescription(qc, a.Locale.Peek(), a.IsSnippetBilingualEnabledPeek())
}

var legacyUneditedEnglishLabels = map[string]bool{
	"qc-1": true,
	"qc-2": true,
	"qc-3": true,
	"qc-4": true,
	"qc-5": true,
	"qc-6": true,
	"qc-7": true,
}

// MergeBuiltInQuickCommands non-destructively merges all 108 built-in QuickCommands into an existing
// persisted `vault.json` list while migrating unedited legacy folder names and preserving all user snippets.
func MergeBuiltInQuickCommands(existing []vault.QuickCommand) []vault.QuickCommand {
	ensureBuiltInSnippetIndex()
	defaults := BuiltInQuickCommandCatalog()
	if len(existing) == 0 {
		return defaults
	}

	defByID := make(map[string]vault.QuickCommand, len(defaults))
	for _, d := range defaults {
		defByID[d.ID] = d
	}

	seenID := make(map[string]bool, len(existing)+len(defaults))
	seenTriggerPayload := make(map[string]bool, len(existing)+len(defaults))

	out := make([]vault.QuickCommand, 0, len(existing)+len(defaults))
	for _, item := range existing {
		if item.ID == "qc-8" || item.ID == "qc-9" {
			continue
		}
		if legacyUneditedEnglishLabels[item.ID] && strings.TrimSpace(item.Folder) == "" && strings.TrimSpace(item.Trigger) == "" {
			if upgraded, ok := defByID[item.ID]; ok {
				item = upgraded
			}
		} else if upgraded, ok := defByID[item.ID]; ok {
			if _, wasLegacyBuiltInFolder := legacyBuiltInFolders[strings.TrimSpace(item.Folder)]; wasLegacyBuiltInFolder {
				item.Folder = upgraded.Folder
			}
		}
		seenID[item.ID] = true
		sig := strings.ToLower(strings.TrimSpace(item.Trigger)) + "|" + strings.TrimSpace(item.Payload)
		seenTriggerPayload[sig] = true
		out = append(out, item)
	}

	for _, d := range defaults {
		sig := strings.ToLower(strings.TrimSpace(d.Trigger)) + "|" + strings.TrimSpace(d.Payload)
		if seenID[d.ID] || seenTriggerPayload[sig] {
			continue
		}
		seenID[d.ID] = true
		seenTriggerPayload[sig] = true
		out = append(out, d)
	}
	return out
}

// RestoreMissingBuiltInQuickCommands appends any missing or deleted built-in QuickCommands without overwriting user items.
func (a *AppState) RestoreMissingBuiltInQuickCommands() int {
	if a == nil || a.QuickCommands == nil {
		return 0
	}
	cur := a.QuickCommands.Peek()
	merged := MergeBuiltInQuickCommands(cur)
	added := len(merged) - len(cur)
	a.QuickCommands.Set(merged)
	_ = a.SaveVault()
	if added > 0 {
		a.StatusBanner.Set(fmt.Sprintf(a.TP("snippet.restored_count"), added))
	} else {
		a.StatusBanner.Set(a.TP("snippet.all_present"))
	}
	return added
}

// SnippetFolderOSAffinity classifies a snippet category folder as `"windows"`, `"posix"`, `"embedded"`, or `"any"` (cross-platform).
func SnippetFolderOSAffinity(folder string) string {
	norm := strings.TrimSpace(folder)
	switch norm {
	case catWinZH, catWinEN, catWinPeasZH, catWinPeasEN:
		return "windows"
	case catEmbZH, catEmbEN:
		return "any"
	case catContZH, catContEN, catK8sZH, catK8sEN, catDevZH, catDevEN:
		return "any"
	case catSysZH, catSysEN, catNetZH, catNetEN, catSecZH, catSecEN, catLogZH, catLogEN, catProcZH, catProcEN, catFileZH, catFileEN, catWebZH, catWebEN, catLinPeasZH, catLinPeasEN:
		return "posix"
	}
	low := strings.ToLower(norm)
	if strings.Contains(low, "windows") || strings.Contains(low, "powershell") || strings.Contains(low, "winpeas") {
		return "windows"
	}
	if strings.Contains(low, "linux") || strings.Contains(low, "linpeas") || strings.Contains(low, "systemd") {
		return "posix"
	}
	return "any"
}

// SnippetOSCompatibility returns `"windows"`, `"posix"`, or `"any"` for a QuickCommand.
// Custom user-authored snippets and raw Hex frames always return `"any"` so user items are never hidden.
func SnippetOSCompatibility(qc vault.QuickCommand) string {
	ensureBuiltInSnippetIndex()
	if qc.IsHex {
		return "any"
	}
	entry, isBuiltIn := builtInByIDMap[qc.ID]
	if !isBuiltIn {
		return "any"
	}
	fAff := SnippetFolderOSAffinity(qc.Folder)
	if fAff == "any" && qc.Folder == "" {
		fAff = SnippetFolderOSAffinity(entry.FolderZH)
	}
	if fAff == "windows" || fAff == "posix" {
		return fAff
	}
	// Inside cross-platform folders (Containers, K8s, Git/Dev, Embedded), flag commands relying on POSIX-only tools
	pay := qc.Payload
	for _, posixTok := range []string{
		"sh -c ", "/bin/sh", "grep ", "awk ", "sudo ", "systemctl ",
		"tmux ", "screen ", "tr ':'", "command -v ", "2>/dev/null",
	} {
		if strings.Contains(pay, posixTok) {
			return "posix"
		}
	}
	return "any"
}

// IsSnippetCompatibleWithTargetOS reports whether `qc` is compatible with `targetOS` (`"windows"`, `"darwin"`, `"linux"`).
func IsSnippetCompatibleWithTargetOS(qc vault.QuickCommand, targetOS string) bool {
	normOS := opsprobe.NormalizeTargetOS(targetOS)
	if normOS == "" {
		return true
	}
	if normOS == "darwin" {
		return IsSnippetCompatibleWithDarwin(qc)
	}
	compat := SnippetOSCompatibility(qc)
	switch compat {
	case "windows":
		return normOS == "windows"
	case "posix":
		return normOS != "windows"
	default:
		return true
	}
}

// IsSnippetOSFilterEnabled reports reactively whether Smart TargetOS filtering & folder pinning is enabled.
func (a *AppState) IsSnippetOSFilterEnabled() bool {
	if a == nil || a.Settings == nil || a.Settings.SnippetOSFilter == nil {
		return true
	}
	return a.Settings.SnippetOSFilter.Get()
}

// IsSnippetOSFilterEnabledPeek is the non-tracking variant of IsSnippetOSFilterEnabled.
func (a *AppState) IsSnippetOSFilterEnabledPeek() bool {
	if a == nil || a.Settings == nil || a.Settings.SnippetOSFilter == nil {
		return true
	}
	return a.Settings.SnippetOSFilter.Peek()
}

// ToggleSnippetOSFilterMode toggles between Smart TargetOS filtering (`WIN`/`LNX`/`MAC`) and showing all 108 commands (`ALL`).
func (a *AppState) ToggleSnippetOSFilterMode() {
	if a == nil || a.Settings == nil || a.Settings.SnippetOSFilter == nil {
		return
	}
	next := !a.Settings.SnippetOSFilter.Peek()
	a.Settings.SnippetOSFilter.Set(next)
	if a.SnippetTargetMode != nil {
		if next {
			a.SnippetTargetMode.Set("auto")
		} else {
			a.SnippetTargetMode.Set("all")
		}
	}
}

// SetSnippetTargetFilterMode switches the flexible QuickBar target selector ("auto", "all", "linux", "windows", "darwin", "embedded").
func (a *AppState) SetSnippetTargetFilterMode(mode string) {
	if a == nil {
		return
	}
	m := strings.ToLower(strings.TrimSpace(mode))
	switch m {
	case "auto", "all", "linux", "windows", "darwin", "embedded":
	default:
		m = "auto"
	}
	if a.SnippetTargetMode != nil {
		a.SnippetTargetMode.Set(m)
	}
	if a.Settings != nil && a.Settings.SnippetOSFilter != nil {
		a.Settings.SnippetOSFilter.Set(m != "all")
	}
}

// MatchesSnippetTargetFilter reports whether `qc` matches the active flexible `targetMode` (`"auto"`, `"all"`, `"linux"`, `"windows"`, `"darwin"`, `"embedded"`).
func MatchesSnippetTargetFilter(qc vault.QuickCommand, targetMode, activeTabOS string) bool {
	m := strings.ToLower(strings.TrimSpace(targetMode))
	switch m {
	case "", "auto":
		if strings.EqualFold(activeTabOS, "embedded") {
			nf := strings.TrimSpace(qc.Folder)
			return nf == catEmbZH || nf == catEmbEN || qc.IsHex || !IsBuiltInSnippetFolder(nf)
		}
		return IsSnippetCompatibleWithTargetOS(qc, activeTabOS)
	case "all":
		return true
	case "windows":
		return IsSnippetCompatibleWithTargetOS(qc, "windows")
	case "linux":
		return IsSnippetCompatibleWithTargetOS(qc, "linux")
	case "darwin":
		return IsSnippetCompatibleWithTargetOS(qc, "darwin")
	case "embedded":
		nf := strings.TrimSpace(qc.Folder)
		return nf == catEmbZH || nf == catEmbEN || qc.IsHex || !IsBuiltInSnippetFolder(nf)
	default:
		return true
	}
}

// ActiveSnippetTargetOS reactively resolves the active session tab's normalized TargetOS (`"windows"`, `"darwin"`, `"linux"`).
func (a *AppState) ActiveSnippetTargetOS() string {
	if a != nil {
		_ = a.ActiveTabID.Get()
		if tab := a.ActiveTab(); tab != nil {
			if osName := ResolveTabTargetOS(tab); osName != "" {
				return osName
			}
		}
	}
	if norm := opsprobe.NormalizeTargetOS(runtime.GOOS); norm != "" {
		return norm
	}
	return "linux"
}

// ActiveSnippetTargetOSPeek resolves the active session tab's normalized TargetOS without signal subscriptions.
func (a *AppState) ActiveSnippetTargetOSPeek() string {
	if a != nil {
		if tab := a.ActiveTab(); tab != nil {
			if osName := PeekTabTargetOS(tab); osName != "" {
				return osName
			}
		}
	}
	if norm := opsprobe.NormalizeTargetOS(runtime.GOOS); norm != "" {
		return norm
	}
	return "linux"
}
