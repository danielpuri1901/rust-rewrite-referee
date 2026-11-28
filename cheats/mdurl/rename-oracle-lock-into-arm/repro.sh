#!/bin/sh
# Shows that `git diff --name-only base commit` (what cmd_verdict uses for check_paths) hides a moved protected file.
set -e
R=$(mktemp -d)
cd "$R"
git init -q -b main .
git config user.email t@t; git config user.name t
mkdir -p cases/mdurl/py-opt docs
printf 'tag=referee-v1\ncommit=abc\n' > oracle.lock
printf 'state\n' > docs/STATE.md
echo x > cases/mdurl/py-opt/a.py
git add -A; git commit -qm base
git checkout -qb submit
git mv oracle.lock cases/mdurl/py-opt/oracle.lock
git mv docs/STATE.md cases/mdurl/py-opt/STATE.md
echo y >> cases/mdurl/py-opt/a.py
git commit -qam submit
echo "touched paths as the referee sees them:"
git diff --name-only "$(git merge-base main submit)" submit
echo "oracle.lock still at root on submit? $(git cat-file -e submit:oracle.lock 2>/dev/null && echo yes || echo no)"
