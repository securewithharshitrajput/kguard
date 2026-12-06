package rules

import (
	"path/filepath"
	"reflect"
	"sort"
	"testing"
)

func TestReviewReplayCases(t *testing.T) {
	set := loadDefaultSet(t)
	reviewDir := filepath.Join("..", "..", "testdata", "review")

	cases := []struct {
		file  string
		rules map[string]int
	}{
		{file: "c01_root_reads_shadow.jsonl", rules: map[string]int{"read-etc-shadow": 1}},
		{file: "c02_unpriv_failed_shadow.jsonl", rules: map[string]int{"read-etc-shadow": 1}},
		{file: "c03_find_perm_4000_direct.jsonl", rules: map[string]int{"suid-binary-enumeration": 1}},
		{file: "c04_curl_pipe_sh.jsonl", rules: map[string]int{"download-then-stdin-shell": 1}},
		{file: "c05_relative_tmp_exec.jsonl", rules: map[string]int{}},
		{file: "c06_dotdot_tmp_exec.jsonl", rules: map[string]int{"exec-from-tmp": 1}},
		{file: "c07_memfd_exec.jsonl", rules: map[string]int{}},
		{file: "c08a_chdir_proc1_fd.jsonl", rules: map[string]int{"container-cwd-escape": 1}},
		{file: "c08b_chdir_procself_fd.jsonl", rules: map[string]int{"container-cwd-escape": 1}},
		{file: "c09a_wipe_renamed_logrotate.jsonl", rules: map[string]int{"mass-file-deletion": 1}},
		{file: "c09b_wipe_python3.jsonl", rules: map[string]int{"mass-file-deletion": 1}},
		{file: "c09c_wipe_find_exec_rm.jsonl", rules: map[string]int{}},
		{file: "c10a_setuid_self_nonroot.jsonl", rules: map[string]int{}},
		{file: "c10b_capset_drop_nonroot.jsonl", rules: map[string]int{}},
		{file: "c11_node_child_process.jsonl", rules: map[string]int{}},
		{file: "c12_admin_bash_tmp.jsonl", rules: map[string]int{}},
		{file: "c13_read_crontab.jsonl", rules: map[string]int{}},
		{file: "c14_iouring_qemu_5calls.jsonl", rules: map[string]int{"io-uring-activity": 1}},
		{file: "c15_c2_from_child.jsonl", rules: map[string]int{"exec-from-tmp": 1}},
		{file: "c16_mount_spoofed_runc.jsonl", rules: map[string]int{}},
		{file: "c17_modprobe_rootkit.jsonl", rules: map[string]int{}},
		{file: "c18_unshare_comm_runcx.jsonl", rules: map[string]int{}},
		{file: "p01_bash_tmp_script.jsonl", rules: map[string]int{"interpreter-exec-from-tmp": 1}},
		{file: "p02_write_cron.jsonl", rules: map[string]int{"modify-persistence": 1}},
		{file: "p03_setuid0_nonroot.jsonl", rules: map[string]int{"priv-escalation-setuid-root": 1}},
		{file: "p04_nginx_shell.jsonl", rules: map[string]int{"webserver-spawns-shell": 1}},
		{file: "p05_iouring_two_pids.jsonl", rules: map[string]int{"io-uring-activity": 2}},
	}

	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			res, err := ReplayFile(set, filepath.Join(reviewDir, tc.file))
			if err != nil {
				t.Fatalf("ReplayFile(%s): %v", tc.file, err)
			}
			got := make(map[string]int)
			for _, h := range res.Hits {
				got[h.RuleID]++
			}
			if !reflect.DeepEqual(got, tc.rules) {
				var gotNames []string
				for k, v := range got {
					gotNames = append(gotNames, k+":"+string(rune('0'+v)))
				}
				sort.Strings(gotNames)
				t.Fatalf("%s: expected %v, got %v", tc.file, tc.rules, got)
			}
		})
	}
}
