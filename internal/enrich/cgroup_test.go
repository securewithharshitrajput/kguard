package enrich

import "testing"

func TestContainerIDFromCgroup(t *testing.T) {
	const id = "06b16b928e3c0123456789abcdef0123456789abcdef0123456789abcdef0123"
	want12 := id[:12]

	cases := []struct {
		name    string
		content string
		want    string
	}{
		{
			name:    "rootless_podman_conmon_scope",
			content: "0::/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-conmon-" + id + ".scope\n",
			want:    "",
		},
		{
			name:    "rootless_podman_container_scope",
			content: "0::/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-" + id + ".scope/container\n",
			want:    want12,
		},
		{
			name:    "docker_scope",
			content: "0::/system.slice/docker-" + id + ".scope\n",
			want:    want12,
		},
		{
			name:    "kubepods_containerd_scope",
			content: "0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1234.slice/cri-containerd-" + id + ".scope\n",
			want:    want12,
		},
		{
			name:    "crio_conmon_scope",
			content: "0::/system.slice/crio-conmon-" + id + ".scope\n",
			want:    "",
		},
		{
			name:    "user_session_scope",
			content: "0::/user.slice/user-1000.slice/session-2.scope\n",
			want:    "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := containerIDFromCgroup(tc.content); got != tc.want {
				t.Fatalf("containerIDFromCgroup(%q) = %q, want %q", tc.content, got, tc.want)
			}
		})
	}
}
