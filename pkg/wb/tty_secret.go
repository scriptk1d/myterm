// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package wb

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

const maxSecretLineBytes = 512

// ReadSecretLineFromReader reads a single trimmed secret line from an arbitrary `io.Reader` (used by `--stdin`,
// `--relay-token-stdin`, `--vault-password-stdin`, and unit tests).
func ReadSecretLineFromReader(r io.Reader) (string, error) {
	if r == nil {
		return "", errors.New("nil stdin reader")
	}
	br := bufio.NewReader(io.LimitReader(r, maxSecretLineBytes))
	line, err := br.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	line = strings.TrimRight(line, "\r\n")
	if line == "" && errors.Is(err, io.EOF) {
		return "", errors.New("empty secret on standard input")
	}
	return line, nil
}

// PromptSecretNoEcho prompts on `promptOut` and reads a single line from `in` with terminal echo disabled.
// If `in` is an `*os.File` connected to an interactive terminal, OS-native termios/console mode restores echo
// both on normal completion and on `SIGINT` / `SIGTERM`.
func PromptSecretNoEcho(in io.Reader, promptOut io.Writer, prompt string) (string, error) {
	f, ok := in.(*os.File)
	if !ok || !isTerminalFD(f.Fd()) {
		return "", NewServiceError(
			ServiceExitInvalidArgs,
			ReasonInvalidArgs,
			"standard input is not an interactive terminal; pass --stdin or --generate instead",
		)
	}
	if promptOut != nil && prompt != "" {
		_, _ = fmt.Fprint(promptOut, prompt)
	}
	restoreEcho, err := disableTerminalEcho(f.Fd())
	if err != nil {
		return "", NewServiceError(
			ServiceExitBackendUnavailable,
			ReasonBackendUnavailable,
			fmt.Sprintf("unable to disable terminal echo safely: %v", err),
		)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	doneCh := make(chan struct{})
	go func() {
		select {
		case <-sigCh:
			restoreEcho()
			if promptOut != nil {
				_, _ = fmt.Fprintln(promptOut)
			}
			os.Exit(130)
		case <-doneCh:
		}
	}()
	defer func() {
		close(doneCh)
		signal.Stop(sigCh)
		restoreEcho()
		if promptOut != nil {
			_, _ = fmt.Fprintln(promptOut)
		}
	}()

	var buf []byte
	var one [1]byte
	for len(buf) < maxSecretLineBytes {
		n, rErr := f.Read(one[:])
		if n > 0 {
			ch := one[0]
			if ch == '\n' {
				break
			}
			if ch == '\r' {
				continue
			}
			buf = append(buf, ch)
		}
		if rErr != nil {
			if errors.Is(rErr, io.EOF) && len(buf) > 0 {
				break
			}
			return "", rErr
		}
	}
	return string(buf), nil
}
