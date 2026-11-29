//go:build unix

package manifest

import "syscall"

const syscallNoFollow = syscall.O_NOFOLLOW
