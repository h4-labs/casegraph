package archive

import "testing"

func FuzzSafeJoin(f *testing.F) {
	f.Add("sub/report.json")
	f.Add("../../etc/passwd")
	f.Add(`C:\Windows\System32\cmd.exe`)
	f.Add("a/b\x00/c")
	f.Add("./ok.log")
	base := f.TempDir()
	f.Fuzz(func(t *testing.T, member string) {
		_, _ = safeJoin(base, member)
	})
}
