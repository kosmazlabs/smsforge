package buildinfo

import "testing"

func TestCurrentNeverReturnsEmptyMetadata(t *testing.T) {
	t.Parallel()

	oldVersion, oldCommit, oldBuildTime := Version, Commit, BuildTime
	t.Cleanup(func() {
		Version, Commit, BuildTime = oldVersion, oldCommit, oldBuildTime
	})
	Version, Commit, BuildTime = "", "", ""

	info := Current("")
	if info.Service == "" || info.Version == "" || info.Commit == "" || info.BuildTime == "" {
		t.Fatalf("Current() returned empty metadata: %#v", info)
	}
}
