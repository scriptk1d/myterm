/**
 * @file i18n_phase17.go
 * @brief Schema and UI localization entries for NLA/CredSSP RDP, RDP6 Planar/RLE color depths, VeNCrypt VNC fields,
 *        and the Live VNC/RDP Protocol Handshake & Diagnostic Log Console.
 * @ingroup workbench
 */
package workbench

func init() {
	for k, v := range map[string]string{
		"Username (Optional, VeNCrypt Plain)":                                   "用户名（可选，VeNCrypt 认证）",
		"32-bit TrueColor (RDP6 Planar)":                                        "32 位真彩色 (RDP6 Planar)",
		"24-bit HighColor (Interleaved RLE)":                                    "24 位高彩色 (标准 RLE 推荐)",
		"16-bit Fast Bandwidth (RLE)":                                           "16 位低带宽高速模式 (RLE)",
		"Negotiate NLA / TLS Security (CredSSP / PROTOCOL_SSL)":                 "启用 NLA / TLS 安全加密层 (CredSSP / SSL)",
		"Enable Network Level Authentication (NLA / CredSSP when password set)": "填写密码时自动启用网络级身份验证 (NLA / CredSSP)",
	} {
		zhSchemaTerms[k] = v
	}

	mergeCatalog := func(lang string, entries map[string]string) {
		dst, ok := uiCatalogs[lang]
		if !ok {
			dst = make(map[string]string, len(entries))
			uiCatalogs[lang] = dst
		}
		for k, v := range entries {
			dst[k] = v
		}
	}

	mergeCatalog("en", map[string]string{
		"desk.proto_log":       "Protocol Log",
		"desk.proto_log_title": "Live VNC / RDP Protocol Handshake & Diagnostic Log",
		"desk.copy_log":        "Copy Log",
		"desk.clear_log":       "Clear",
		"desk.log_empty":       "Waiting for VNC / RDP handshake diagnostic events…",
	})

	mergeCatalog("zh-CN", map[string]string{
		"desk.proto_log":       "协议日志",
		"desk.proto_log_title": "VNC / RDP 实时协议握手与故障诊断日志",
		"desk.copy_log":        "复制日志",
		"desk.clear_log":       "清空",
		"desk.log_empty":       "正在等待 VNC / RDP 协议握手与帧缓冲日志…",
	})
}
