// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build windows

package mydesk

import (
	"fmt"
	"net"
	"os"

	"golang.org/x/sys/windows"
)

func buildWindowsControlSDDL() string {
	// Always permit LocalSystem (SY) and Administrators (BA), plus the current process user SID
	// and (when running as LocalSystem session worker) the active interactive desktop user SID.
	sids := make(map[string]bool)
	var extra string

	if tok := windows.GetCurrentProcessToken(); tok != 0 {
		if tu, err := tok.GetTokenUser(); err == nil && tu != nil && tu.User.Sid != nil {
			sidStr := tu.User.Sid.String()
			if sidStr != "" && sidStr != "S-1-5-18" && !sids[sidStr] {
				sids[sidStr] = true
				extra += fmt.Sprintf("(A;OICI;FA;;;%s)", sidStr)
			}
		}
	}
	if activeSID := queryActiveInteractiveUserSIDWindows(); activeSID != "" && activeSID != "S-1-5-18" && !sids[activeSID] {
		sids[activeSID] = true
		extra += fmt.Sprintf("(A;OICI;FA;;;%s)", activeSID)
	}
	if extra == "" {
		extra = "(A;OICI;FA;;;OW)"
	}
	return "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)" + extra
}

func queryActiveInteractiveUserSIDWindows() string {
	tok, ok := queryInteractiveUserRawToken()
	if !ok || tok == 0 {
		return ""
	}
	defer windows.CloseHandle(windows.Handle(tok))
	tu, err := windows.Token(tok).GetTokenUser()
	if err != nil || tu == nil || tu.User.Sid == nil {
		return ""
	}
	return tu.User.Sid.String()
}

func applyWindowsControlDACL(path string) error {
	sd, err := windows.SecurityDescriptorFromString(buildWindowsControlSDDL())
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	)
}

func prepareSecureControlDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return applyWindowsControlDACL(dir)
}

func listenSecureControlSocket(sockPath string) (net.Listener, error) {
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, err
	}
	if err := applyWindowsControlDACL(sockPath); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, err
	}
	return ln, nil
}

func verifyControlPeerIdentity(_ net.Conn, expectedUIDOverride *uint32) error {
	if expectedUIDOverride != nil && *expectedUIDOverride != 0 {
		return ErrControlPeerUnauthorized
	}
	return nil
}
