/**
 * @file i18n_v135.go
 * @brief Four-language UI translations (`en`, `zh-CN`, `zh-TW`, `ja`) for `myterm v1.35.0`:
 *        Per-tab runtime OS differentiation (Windows Services, Windows Task Scheduler, WSL Distributions,
 *        Hyper-V VMs, Windows Process Termination, macOS `launchd`) and high-speed Win32 Remote Control actions.
 * @ingroup workbench
 */
package workbench

func init() {
	mergeV135 := func(lang string, entries map[string]string) {
		dst, ok := uiCatalogs[lang]
		if !ok {
			dst = make(map[string]string, len(entries))
			uiCatalogs[lang] = dst
		}
		for k, v := range entries {
			dst[k] = v
		}
	}

	mergeV135("en", map[string]string{
		"desk.send_taskmgr":      "TaskMgr",
		"ops.tab_win_services":   "Win Services",
		"ops.tab_win_tasks":      "Task Sched",
		"ops.tab_wsl":            "WSL",
		"ops.tab_launchd":        "launchd",
		"ops.act_start":          "Start",
		"ops.act_stop":           "Stop",
		"ops.act_restart":        "Restart",
		"ops.act_inspect":        "Inspect",
		"ops.win_svc_auto":       "Auto",
		"ops.win_svc_disable":    "Disable",
		"ops.win_svc_events":     "Events",
		"ops.win_task_run":       "Run Now",
		"ops.win_task_enable":    "Enable",
		"ops.win_task_disable":   "Disable",
		"ops.win_task_info":      "Details",
		"ops.wsl_shell":          "WSL Shell",
		"ops.wsl_terminate":      "Terminate",
		"ops.wsl_default":        "Set Default",
		"ops.wsl_shutdown_all":   "Shutdown All WSL",
		"ops.empty_win_services": "No matching Windows services found.",
		"ops.empty_win_tasks":    "No matching Windows scheduled tasks found.",
		"ops.empty_wsl":          "No WSL distributions installed on target Windows host.",
		"ops.empty_launchd":      "No matching macOS launchd services found.",
		"proc.win_stop":          "End Task",
		"proc.win_kill":          "Force Kill",
	})

	mergeV135("zh-CN", map[string]string{
		"desk.send_taskmgr":      "任务管理器",
		"ops.tab_win_services":   "Win 服务",
		"ops.tab_win_tasks":      "计划任务",
		"ops.tab_wsl":            "WSL 子系统",
		"ops.tab_launchd":        "launchd",
		"ops.act_start":          "启动",
		"ops.act_stop":           "停止",
		"ops.act_restart":        "重启",
		"ops.act_inspect":        "详情",
		"ops.win_svc_auto":       "自启",
		"ops.win_svc_disable":    "禁用",
		"ops.win_svc_events":     "事件",
		"ops.win_task_run":       "立即运行",
		"ops.win_task_enable":    "启用",
		"ops.win_task_disable":   "禁用",
		"ops.win_task_info":      "详情",
		"ops.wsl_shell":          "进入终端",
		"ops.wsl_terminate":      "终止",
		"ops.wsl_default":        "设为默认",
		"ops.wsl_shutdown_all":   "关闭全部 WSL",
		"ops.empty_win_services": "未找到匹配的 Windows 系统服务。",
		"ops.empty_win_tasks":    "未找到匹配的 Windows 计划任务。",
		"ops.empty_wsl":          "目标 Windows 主机未安装 WSL 子系统分发版。",
		"ops.empty_launchd":      "未找到匹配的 macOS launchd 服务。",
		"proc.win_stop":          "结束进程",
		"proc.win_kill":          "强制终止",
	})

	mergeV135("zh-TW", map[string]string{
		"desk.send_taskmgr":      "工作管理員",
		"ops.tab_win_services":   "Win 服務",
		"ops.tab_win_tasks":      "排程工作",
		"ops.tab_wsl":            "WSL 子系統",
		"ops.tab_launchd":        "launchd",
		"ops.act_start":          "啟動",
		"ops.act_stop":           "停止",
		"ops.act_restart":        "重啟",
		"ops.act_inspect":        "詳情",
		"ops.win_svc_auto":       "自啟",
		"ops.win_svc_disable":    "停用",
		"ops.win_svc_events":     "事件",
		"ops.win_task_run":       "立即執行",
		"ops.win_task_enable":    "啟用",
		"ops.win_task_disable":   "停用",
		"ops.win_task_info":      "詳情",
		"ops.wsl_shell":          "進入終端",
		"ops.wsl_terminate":      "終止",
		"ops.wsl_default":        "設為預設",
		"ops.wsl_shutdown_all":   "關閉全部 WSL",
		"ops.empty_win_services": "未找到符合的 Windows 系統服務。",
		"ops.empty_win_tasks":    "未找到符合的 Windows 排程工作。",
		"ops.empty_wsl":          "目標 Windows 主機未安裝 WSL 子系統散發版。",
		"ops.empty_launchd":      "未找到符合的 macOS launchd 服務。",
		"proc.win_stop":          "結束處理程序",
		"proc.win_kill":          "強制終止",
	})

	mergeV135("ja", map[string]string{
		"desk.send_taskmgr":      "タスク管理",
		"ops.tab_win_services":   "Win サービス",
		"ops.tab_win_tasks":      "タスク計画",
		"ops.tab_wsl":            "WSL 環境",
		"ops.tab_launchd":        "launchd",
		"ops.act_start":          "起動",
		"ops.act_stop":           "停止",
		"ops.act_restart":        "再起動",
		"ops.act_inspect":        "詳細",
		"ops.win_svc_auto":       "自動起動",
		"ops.win_svc_disable":    "無効化",
		"ops.win_svc_events":     "イベント",
		"ops.win_task_run":       "今すぐ実行",
		"ops.win_task_enable":    "有効化",
		"ops.win_task_disable":   "無効化",
		"ops.win_task_info":      "詳細",
		"ops.wsl_shell":          "WSL 端末",
		"ops.wsl_terminate":      "終了",
		"ops.wsl_default":        "既定に設定",
		"ops.wsl_shutdown_all":   "全 WSL 停止",
		"ops.empty_win_services": "一致する Windows サービスが見つかりません。",
		"ops.empty_win_tasks":    "一致する Windows スケジュールタスクが見つかりません。",
		"ops.empty_wsl":          "対象の Windows ホストに WSL ディストリビューションがありません。",
		"ops.empty_launchd":      "一致する macOS launchd サービスが見つかりません。",
		"proc.win_stop":          "タスク終了",
		"proc.win_kill":          "強制終了",
	})
}
