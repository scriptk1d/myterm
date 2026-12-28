// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file countries.go
 * @brief Localized country/region display names (en, zh-CN, zh-TW, ja) for ISO 3166-1 alpha-2
 *        codes and special network scopes (LAN, LO, CGNAT, LL, MC, ANYCAST).
 * @ingroup geoip
 */
package geoip

import "strings"

type countryNameSet struct {
	EN   string
	ZhCN string
	ZhTW string
	JA   string
}

var builtinCountryNames = map[string]countryNameSet{
	// Special / non-public scopes
	"LO":      {EN: "Localhost", ZhCN: "本机回环", ZhTW: "本機迴環", JA: "ローカルホスト"},
	"LAN":     {EN: "Private LAN", ZhCN: "私有内网", ZhTW: "私有內網", JA: "プライベートLAN"},
	"CGNAT":   {EN: "CGNAT / Mesh", ZhCN: "共享地址/组网", ZhTW: "共享位址/組網", JA: "CGNAT / メッシュ"},
	"TUN":     {EN: "TUN / Fake-IP", ZhCN: "虚拟隧道/Fake-IP", ZhTW: "虛擬隧道/Fake-IP", JA: "仮想TUN/Fake-IP"},
	"LL":      {EN: "Link-Local", ZhCN: "链路本地", ZhTW: "鏈路本地", JA: "リンクローカル"},
	"MC":      {EN: "Multicast", ZhCN: "组播地址", ZhTW: "群播位址", JA: "マルチキャスト"},
	"PRIVATE": {EN: "Private Network", ZhCN: "私有网络", ZhTW: "私有網路", JA: "プライベート網"},

	// Common countries & regions (fallback when MMDB omits localized names)
	"US": {EN: "United States", ZhCN: "美国", ZhTW: "美國", JA: "アメリカ"},
	"CN": {EN: "China", ZhCN: "中国", ZhTW: "中國", JA: "中国"},
	"HK": {EN: "Hong Kong", ZhCN: "中国香港", ZhTW: "香港", JA: "香港"},
	"TW": {EN: "Taiwan", ZhCN: "中国台湾", ZhTW: "台灣", JA: "台湾"},
	"MO": {EN: "Macao", ZhCN: "中国澳门", ZhTW: "澳門", JA: "マカオ"},
	"SG": {EN: "Singapore", ZhCN: "新加坡", ZhTW: "新加坡", JA: "シンガポール"},
	"JP": {EN: "Japan", ZhCN: "日本", ZhTW: "日本", JA: "日本"},
	"KR": {EN: "South Korea", ZhCN: "韩国", ZhTW: "韓國", JA: "韓国"},
	"DE": {EN: "Germany", ZhCN: "德国", ZhTW: "德國", JA: "ドイツ"},
	"GB": {EN: "United Kingdom", ZhCN: "英国", ZhTW: "英國", JA: "イギリス"},
	"FR": {EN: "France", ZhCN: "法国", ZhTW: "法國", JA: "フランス"},
	"NL": {EN: "Netherlands", ZhCN: "荷兰", ZhTW: "荷蘭", JA: "オランダ"},
	"CA": {EN: "Canada", ZhCN: "加拿大", ZhTW: "加拿大", JA: "カナダ"},
	"AU": {EN: "Australia", ZhCN: "澳大利亚", ZhTW: "澳洲", JA: "オーストラリア"},
	"IN": {EN: "India", ZhCN: "印度", ZhTW: "印度", JA: "インド"},
	"RU": {EN: "Russia", ZhCN: "俄罗斯", ZhTW: "俄羅斯", JA: "ロシア"},
	"BR": {EN: "Brazil", ZhCN: "巴西", ZhTW: "巴西", JA: "ブラジル"},
	"SE": {EN: "Sweden", ZhCN: "瑞典", ZhTW: "瑞典", JA: "スウェーデン"},
	"CH": {EN: "Switzerland", ZhCN: "瑞士", ZhTW: "瑞士", JA: "スイス"},
	"IE": {EN: "Ireland", ZhCN: "爱尔兰", ZhTW: "愛爾蘭", JA: "アイルランド"},
	"IT": {EN: "Italy", ZhCN: "意大利", ZhTW: "義大利", JA: "イタリア"},
	"ES": {EN: "Spain", ZhCN: "西班牙", ZhTW: "西班牙", JA: "スペイン"},
	"PL": {EN: "Poland", ZhCN: "波兰", ZhTW: "波蘭", JA: "ポーランド"},
	"FI": {EN: "Finland", ZhCN: "芬兰", ZhTW: "芬蘭", JA: "フィンランド"},
	"NO": {EN: "Norway", ZhCN: "挪威", ZhTW: "挪威", JA: "ノルウェー"},
	"DK": {EN: "Denmark", ZhCN: "丹麦", ZhTW: "丹麥", JA: "デンマーク"},
	"AT": {EN: "Austria", ZhCN: "奥地利", ZhTW: "奧地利", JA: "オーストリア"},
	"BE": {EN: "Belgium", ZhCN: "比利时", ZhTW: "比利時", JA: "ベルギー"},
	"CZ": {EN: "Czechia", ZhCN: "捷克", ZhTW: "捷克", JA: "チェコ"},
	"AE": {EN: "United Arab Emirates", ZhCN: "阿联酋", ZhTW: "阿聯酋", JA: "アラブ首長国連邦"},
	"IL": {EN: "Israel", ZhCN: "以色列", ZhTW: "以色列", JA: "イスラエル"},
	"TR": {EN: "Turkey", ZhCN: "土耳其", ZhTW: "土耳其", JA: "トルコ"},
	"TH": {EN: "Thailand", ZhCN: "泰国", ZhTW: "泰國", JA: "タイ"},
	"VN": {EN: "Vietnam", ZhCN: "越南", ZhTW: "越南", JA: "ベトナム"},
	"MY": {EN: "Malaysia", ZhCN: "马来西亚", ZhTW: "馬來西亞", JA: "マレーシア"},
	"ID": {EN: "Indonesia", ZhCN: "印度尼西亚", ZhTW: "印尼", JA: "インドネシア"},
	"PH": {EN: "Philippines", ZhCN: "菲律宾", ZhTW: "菲律賓", JA: "フィリピン"},
	"NZ": {EN: "New Zealand", ZhCN: "新西兰", ZhTW: "紐西蘭", JA: "ニュージーランド"},
	"ZA": {EN: "South Africa", ZhCN: "南非", ZhTW: "南非", JA: "南アフリカ"},
	"MX": {EN: "Mexico", ZhCN: "墨西哥", ZhTW: "墨西哥", JA: "メキシコ"},
	"AR": {EN: "Argentina", ZhCN: "阿根廷", ZhTW: "阿根廷", JA: "アルゼンチン"},
	"CL": {EN: "Chile", ZhCN: "智利", ZhTW: "智利", JA: "チリ"},
	"UA": {EN: "Ukraine", ZhCN: "乌克兰", ZhTW: "烏克蘭", JA: "ウクライナ"},
	"RO": {EN: "Romania", ZhCN: "罗马尼亚", ZhTW: "羅馬尼亞", JA: "ルーマニア"},
	"LU": {EN: "Luxembourg", ZhCN: "卢森堡", ZhTW: "盧森堡", JA: "ルクセンブルク"},
	"PT": {EN: "Portugal", ZhCN: "葡萄牙", ZhTW: "葡萄牙", JA: "ポルトガル"},
	"BG": {EN: "Bulgaria", ZhCN: "保加利亚", ZhTW: "保加利亞", JA: "ブルガリア"},
	"CLOUDFLARE": {EN: "Cloudflare", ZhCN: "Cloudflare", ZhTW: "Cloudflare", JA: "Cloudflare"},
	"GOOGLE":     {EN: "Google", ZhCN: "Google", ZhTW: "Google", JA: "Google"},
	"FASTLY":     {EN: "Fastly", ZhCN: "Fastly", ZhTW: "Fastly", JA: "Fastly"},
	"TELEGRAM":   {EN: "Telegram", ZhCN: "Telegram", ZhTW: "Telegram", JA: "Telegram"},
	"TWITTER":    {EN: "X / Twitter", ZhCN: "X / Twitter", ZhTW: "X / Twitter", JA: "X / Twitter"},
	"FACEBOOK":   {EN: "Meta", ZhCN: "Meta", ZhTW: "Meta", JA: "Meta"},
	"NETFLIX":    {EN: "Netflix", ZhCN: "Netflix", ZhTW: "Netflix", JA: "Netflix"},
	"CLOUDFRONT": {EN: "CloudFront", ZhCN: "CloudFront", ZhTW: "CloudFront", JA: "CloudFront"},
}

// LocalizedCountryName returns the best localized display name for an ISO/special code,
// consulting MMDB-provided names first and falling back to the built-in 4-locale table.
func LocalizedCountryName(code, locale string, mmdbNames map[string]string) string {
	code = strings.ToUpper(strings.TrimSpace(code))
	loc := normalizeGeoLocale(locale)
	if len(mmdbNames) > 0 {
		for _, k := range exactLocaleKeys(loc) {
			if v := strings.TrimSpace(mmdbNames[k]); v != "" {
				return v
			}
		}
	}
	if set, ok := builtinCountryNames[code]; ok {
		switch loc {
		case "zh-CN":
			if set.ZhCN != "" {
				return set.ZhCN
			}
		case "zh-TW":
			if set.ZhTW != "" {
				return set.ZhTW
			}
		case "ja":
			if set.JA != "" {
				return set.JA
			}
		default:
			if set.EN != "" {
				return set.EN
			}
		}
	}
	if len(mmdbNames) > 0 {
		for _, k := range localeLookupOrder(loc) {
			if v := strings.TrimSpace(mmdbNames[k]); v != "" {
				return v
			}
		}
	}
	return code
}

func exactLocaleKeys(norm string) []string {
	switch norm {
	case "zh-CN":
		return []string{"zh-CN", "zh"}
	case "zh-TW":
		return []string{"zh-TW"}
	case "ja":
		return []string{"ja"}
	default:
		return []string{"en"}
	}
}

func normalizeGeoLocale(loc string) string {
	l := strings.ToLower(strings.TrimSpace(loc))
	switch {
	case strings.HasPrefix(l, "zh-tw") || strings.HasPrefix(l, "zh-hk") || strings.HasPrefix(l, "zh-hant"):
		return "zh-TW"
	case strings.HasPrefix(l, "zh"):
		return "zh-CN"
	case strings.HasPrefix(l, "ja"):
		return "ja"
	default:
		return "en"
	}
}

func localeLookupOrder(norm string) []string {
	switch norm {
	case "zh-CN":
		return []string{"zh-CN", "zh", "en"}
	case "zh-TW":
		return []string{"zh-TW", "zh-CN", "en"}
	case "ja":
		return []string{"ja", "en"}
	default:
		return []string{"en"}
	}
}
