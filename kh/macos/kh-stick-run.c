// kh-stick-run (21/12/2026): what launchd starts for com.j4y.kh-stick on macOS.
// macOS privacy (TCC) blocked the stick watcher from reading the stick ("Operation not permitted")
// because launchd ran /bin/sh itself, and sh has no Removable Volumes permission. This program
// starts ~/.local/bin/kh-stick as a child (posix_spawn, not exec), so macOS counts the reads as
// this program's: allow it once (prompt, or Privacy & Security), and sh keeps no extra rights.
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>

extern char **environ;

int main(void) {
	const char *home = getenv("HOME");
	if (!home) return 1;
	char script[1024];
	snprintf(script, sizeof script, "%s/.local/bin/kh-stick", home);
	char *argv[] = {"/bin/sh", script, NULL};
	pid_t pid;
	int rc = posix_spawn(&pid, "/bin/sh", NULL, NULL, argv, environ);
	if (rc != 0) {
		fprintf(stderr, "kh-stick-run: cannot start %s: %s\n", script, strerror(rc));
		return 1;
	}
	int st;
	while (waitpid(pid, &st, 0) < 0) {}
	return WIFEXITED(st) ? WEXITSTATUS(st) : 1;
}
