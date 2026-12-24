/**
 * @file i18n_v133.go
 * @brief Four-language UI translations (`en`, `zh-CN`, `zh-TW`, `ja`) for `myterm v1.33.0`:
 *        1-click quick workload & service state filter pills (`All`, `Running`, `Stopped`, `Active`, `Failed`, `Abnormal`)
 *        for high-density Container, VM, `systemd`, and Kubernetes Pod management.
 * @ingroup workbench
 */
package workbench

func init() {
	mergeV133 := func(lang string, entries map[string]string) {
		dst, ok := uiCatalogs[lang]
		if !ok {
			dst = make(map[string]string, len(entries))
			uiCatalogs[lang] = dst
		}
		for k, v := range entries {
			dst[k] = v
		}
	}

	mergeV133("en", map[string]string{
		"ops.state_all":      "All",
		"ops.state_running":  "Running",
		"ops.state_stopped":  "Stopped",
		"ops.state_active":   "Active",
		"ops.state_failed":   "Failed",
		"ops.state_abnormal": "Abnormal",
	})

	mergeV133("zh-CN", map[string]string{
		"ops.state_all":      "全部",
		"ops.state_running":  "运行中",
		"ops.state_stopped":  "已停止",
		"ops.state_active":   "运行中",
		"ops.state_failed":   "异常",
		"ops.state_abnormal": "异常",
	})

	mergeV133("zh-TW", map[string]string{
		"ops.state_all":      "全部",
		"ops.state_running":  "執行中",
		"ops.state_stopped":  "已停止",
		"ops.state_active":   "執行中",
		"ops.state_failed":   "異常",
		"ops.state_abnormal": "異常",
	})

	mergeV133("ja", map[string]string{
		"ops.state_all":      "すべて",
		"ops.state_running":  "実行中",
		"ops.state_stopped":  "停止中",
		"ops.state_active":   "稼働中",
		"ops.state_failed":   "異常",
		"ops.state_abnormal": "異常",
	})
}
