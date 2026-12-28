//go:build windows

// Copyright (c) 2026 scriptk1d. MIT AND LicenseRef-MITNC-1.0.

package autostart

import (
	"errors"

	"golang.org/x/sys/windows/registry"
)

const winCurrentUserRunKey = `Software\Microsoft\Windows\CurrentVersion\Run`

type nativeWinRegistry struct{}

func defaultNativeWindowsRegistry() WinRegistryBackend {
	return nativeWinRegistry{}
}

func (nativeWinRegistry) GetRunValue(name string) (string, bool, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, winCurrentUserRunKey, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	defer k.Close()

	val, _, vErr := k.GetStringValue(name)
	if errors.Is(vErr, registry.ErrNotExist) {
		return "", false, nil
	}
	if vErr != nil {
		return "", false, vErr
	}
	return val, true, nil
}

func (nativeWinRegistry) SetRunValue(name string, command string) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, winCurrentUserRunKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetStringValue(name, command)
}

func (nativeWinRegistry) DeleteRunValue(name string) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, winCurrentUserRunKey, registry.SET_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer k.Close()

	if dErr := k.DeleteValue(name); dErr != nil && !errors.Is(dErr, registry.ErrNotExist) {
		return dErr
	}
	return nil
}
