#!/usr/bin/env bash
# Posts or withdraws the "Request changes" review of the Python 2.7 / Django 1.11 check on a pull request.
#   needs env: GH_TOKEN, REPO (owner/name), PR_NUMBER      usage: post_compat_review.sh REVIEW_JSON
# 1. Dismiss our own earlier "changes requested" review (found by its hidden marker), so reviews never pile up and a
#    fixed pull request is released.
# 2. If REVIEW_JSON exists, post it as a new review. A failure to post only warns: the red check still blocks.
set -u
marker='<!-- py27-django111-compat-check -->'
for id in $(gh api --paginate "repos/${REPO}/pulls/${PR_NUMBER}/reviews" \
  --jq ".[] | select(.user.login == \"github-actions[bot]\" and .state == \"CHANGES_REQUESTED\" and (.body | contains(\"${marker}\"))) | .id"); do
  gh api -X PUT "repos/${REPO}/pulls/${PR_NUMBER}/reviews/${id}/dismissals" \
    -f message="Superseded by a newer run of the Python 2.7 / Django 1.11 check." > /dev/null \
    && echo "Dismissed earlier review ${id}." || echo "::warning::Could not dismiss review ${id}."
done
if [ ! -s "${1:-}" ]; then
  echo "No findings: nothing to request."
  exit 0
fi
gh api "repos/${REPO}/pulls/${PR_NUMBER}/reviews" --input "$1" > /dev/null \
  && echo "Requested changes." || echo "::warning::Could not post the review (see the log above for the findings)."
exit 0
