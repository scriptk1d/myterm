package migration_test

import (
	"strings"
	"testing"

	"myterm/pkg/migration"
)

func TestMultiFormatSessionMigrationImporters(t *testing.T) {
	// 1. OpenSSH with IdentityAgent, CertificateFile, and LocalForward
	sshCfg := `
Host bastion-eu
    HostName 10.20.0.1
    User secops
    Port 2222
    IdentityFile ~/.ssh/id_ed25519
    CertificateFile ~/.ssh/id_ed25519-cert.pub
    IdentityAgent /tmp/1p-agent.sock
    LocalForward 15432 10.20.1.9:5432
`
	kind, list, err := migration.DetectAndImport("config", sshCfg, migration.FormatAuto)
	if err != nil || kind != migration.FormatOpenSSH || len(list) != 1 {
		t.Fatalf("OpenSSH import failed: kind=%s len=%d err=%v", kind, len(list), err)
	}
	if !strings.Contains(list[0].URI, "cert_path=") || !strings.Contains(list[0].URI, "identity_agent=%2Ftmp%2F1p-agent.sock") {
		t.Fatalf("expected cert_path & identity_agent in URI: %s", list[0].URI)
	}
	if len(list[0].Forwards) != 1 || list[0].Forwards[0].BindAddr != "127.0.0.1:15432" {
		t.Fatalf("unexpected LocalForward parsed: %+v", list[0].Forwards)
	}

	// 2. PuTTY Windows Registry (.reg)
	puttyReg := `Windows Registry Editor Version 5.00

[HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions\Prod%20Gateway]
"HostName"="gw.corp.internal"
"Protocol"="ssh"
"PortNumber"=dword:000008ae
"UserName"="admin"
"ProxyHost"="127.0.0.1"
"ProxyPort"=dword:00000438
"ProxyMethod"=dword:00000002
`
	kind, list, err = migration.DetectAndImport("sessions.reg", puttyReg, migration.FormatAuto)
	if err != nil || kind != migration.FormatPuTTYReg || len(list) != 1 {
		t.Fatalf("PuTTY .reg import failed: kind=%s len=%d err=%v", kind, len(list), err)
	}
	if list[0].Name != "Prod Gateway" || !strings.Contains(list[0].URI, "gw.corp.internal:2222") || !strings.Contains(list[0].URI, "socks5") {
		t.Fatalf("unexpected PuTTY imported session: %+v", list[0])
	}

	// 3. MobaXterm (.mxtsessions)
	moba := `[Bookmarks]
SubRep=Cloud\Production
ImgNum=42
WebNode-01=#109#0%192.168.50.11%22%ubuntu%%-1%-1%%%%%0%0%0%/home/ops/.ssh/id_ed25519%%-1%0%0%0%%1080%%0%0%1#MobaFont%10%0%0%-1%15%236,236,236%30,30,30%180,180,192%0%-1%0%%xterm%-1%-1%0%0%-1%#0#
WinJump=#91#4%192.168.50.20%3389%Administrator#0#
`
	kind, list, err = migration.DetectAndImport("MobaXterm.mxtsessions", moba, migration.FormatAuto)
	if err != nil || kind != migration.FormatMobaXterm || len(list) != 2 {
		t.Fatalf("MobaXterm import failed: kind=%s len=%d err=%v", kind, len(list), err)
	}
	if list[0].Folder != "Cloud/Production" || list[1].Scheme != "rdp" {
		t.Fatalf("unexpected MobaXterm imported list: %+v", list)
	}

	// 4. SecureCRT XML
	crtXML := `<?xml version="1.0" encoding="UTF-8"?>
<VanDyke version="3.0">
  <key name="Sessions">
    <key name="Core-DC">
      <key name="Router-Core-1">
        <string name="Hostname">172.16.0.1</string>
        <string name="Protocol Name">SSH2</string>
        <string name="Username">netadmin</string>
        <dword name="[SSH2] Port">22</dword>
      </key>
    </key>
  </key>
</VanDyke>`
	kind, list, err = migration.DetectAndImport("Sessions.xml", crtXML, migration.FormatAuto)
	if err != nil || kind != migration.FormatSecureCRT || len(list) != 1 || list[0].Folder != "Core-DC" {
		t.Fatalf("SecureCRT XML import failed: kind=%s list=%+v err=%v", kind, list, err)
	}

	// 5. Ansible Inventory INI & CSV round-trip
	ansible := `[k8s_masters]
master-01 ansible_host=10.0.10.11 ansible_port=22 ansible_user=ubuntu
`
	kind, list, err = migration.DetectAndImport("hosts.ini", ansible, migration.FormatAuto)
	if err != nil || kind != migration.FormatAnsibleINI || len(list) != 1 || list[0].Folder != "k8s_masters" {
		t.Fatalf("Ansible import failed: kind=%s list=%+v err=%v", kind, list, err)
	}

	csvOut, err := migration.ExportCSVInventory(list)
	if err != nil {
		t.Fatalf("ExportCSVInventory: %v", err)
	}
	kind, csvList, err := migration.DetectAndImport("inventory.csv", string(csvOut), migration.FormatAuto)
	if err != nil || kind != migration.FormatCSV || len(csvList) != 1 || csvList[0].Name != "master-01" {
		t.Fatalf("CSV round-trip failed: kind=%s list=%+v err=%v", kind, csvList, err)
	}
}
