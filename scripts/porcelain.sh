#!/bin/sh
# Fails when the working tree differs from the commit: a step changed a tracked file (go.mod after a
# tidy, generated code that was out of date) or left a file git does not ignore.
set -eu
changes=$(git status --porcelain --untracked-files=all)
if [ -n "$changes" ]; then
  echo "::error::the working tree is not clean after this job"
  echo "$changes"
  git --no-pager diff --stat
  exit 1
fi
echo "Working tree clean"
