// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package main

import "golang.org/x/sys/windows"

// enableVirtualTerminal asks the Windows console to honor ANSI color. Without
// this mode the console prints the escape bytes as text. An MSYS pty is not a
// console, GetConsoleMode fails, and the pty interprets the codes itself.
func enableVirtualTerminal(fd uintptr) {
	var mode uint32
	handle := windows.Handle(fd)
	if err := windows.GetConsoleMode(handle, &mode); err != nil {
		return
	}
	if mode&windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0 {
		return
	}
	_ = windows.SetConsoleMode(handle, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING)
}
