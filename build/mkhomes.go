//go:build ignore

// mkhomes makes the users' homes inside the engine image's final stage,
// each its user's alone: mode 0700, owned by that user and its group. It
// runs there, as root, before USER engine, because a directory COPY lands
// its destination at the builder's default mode whatever the source had
// and whatever --chmod says of the files inside, and the builders differ
// in what they honour; a directory made in place is the same on every
// builder. It removes its own binary when done, so the final filesystem
// carries no helper. Not part of either module.
package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// passwdHomes is each account of the image's /etc/passwd whose home is
// under /home, by home, to its uid: the signer, the MCP server and the
// platform users, as many as the build made (PLATFORM_USERS), so the
// count is held in one place. A line not of the form, or a home outside
// /home but root's, is refused.
func passwdHomes(path string) (map[string]int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	homes := map[string]int{}
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		fields := strings.Split(line, ":")
		if len(fields) != 7 {
			return nil, fmt.Errorf("%s: a line of %d fields", path, len(fields))
		}
		uid, err := strconv.Atoi(fields[2])
		if err != nil {
			return nil, fmt.Errorf("%s: account %s: uid is not a number", path, fields[0])
		}
		home := fields[5]
		switch {
		case fields[0] == "root" && uid == 0:
			continue
		case home != "/home/"+fields[0] || uid == 0:
			return nil, fmt.Errorf("%s: account %s: home is not /home/%s", path, fields[0], fields[0])
		}
		homes[home] = uid
	}
	return homes, nil
}

func main() {
	homes, err := passwdHomes("/etc/passwd")
	if err != nil {
		panic(err)
	}
	// /home itself is root's and open, whatever the base carries.
	if err := os.MkdirAll("/home", 0o755); err != nil {
		panic(err)
	}
	if err := os.Chmod("/home", 0o755); err != nil {
		panic(err)
	}
	for path, uid := range homes {
		if err := os.MkdirAll(path, 0o700); err != nil {
			panic(err)
		}
		if err := os.Chmod(path, 0o700); err != nil {
			panic(err)
		}
		if err := os.Lchown(path, uid, uid); err != nil {
			panic(err)
		}
	}
	if err := os.Remove(os.Args[0]); err != nil {
		panic(err)
	}
}
