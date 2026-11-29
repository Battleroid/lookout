//go:build unix

package manifest

import (
	"os"
	"syscall"
)

const syscallNoFollow = syscall.O_NOFOLLOW

func hardLinked(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Nlink > 1
}
