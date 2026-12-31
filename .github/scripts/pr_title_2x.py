import hashlib
import html
import http.client
import json
import os
import re

FLAGS = re.ASCII | re.IGNORECASE
PROW_WIP = re.compile(r"^\W?WIP\W", FLAGS)
WIP_INTRO = re.compile(r"^(?:\[WIP\]|\(WIP\)|WIP:|WIP(?=[ \t]))[ \t]*", FLAGS)
MARKER = re.compile(r"^\[[ \t]*release(?:[ \t]+|-)2\.x[ \t]*\][ \t]*", FLAGS)
RELEASE = "2.x"

HISTORY_QUERY = """
query($owner: String!, $name: String!, $number: Int!, $cursor: String) {
  repository(owner: $owner, name: $name) {
    pullRequest(number: $number) {
      timelineItems(first: 100, after: $cursor, itemTypes: [BASE_REF_CHANGED_EVENT]) {
        nodes { ... on BaseRefChangedEvent { previousRefName } }
        pageInfo { hasNextPage endCursor }
      }
    }
  }
}
"""


def prow_wip(title):
    return PROW_WIP.match(title) is not None


def normalize(title, base):
    intro, subject = "", title
    if prow_wip(title):
        match = WIP_INTRO.match(title)
        if not match:
            return title, "unusual WIP introducer"
        intro, subject = match[0], title[match.end():]

    while True:
        match = MARKER.match(subject)
        if not match:
            break
        subject = subject[match.end():]
    if not subject or subject[0].isspace():
        return title, "empty subject or leading whitespace"

    marker = "[release 2.x] " if base == RELEASE else ""
    candidate = intro + marker + subject
    if prow_wip(candidate) != prow_wip(title):
        return title, "Prow WIP state would change"
    return (candidate, "candidate") if candidate != title else (title, "unchanged")


def preview_digest(repo, number, base, old, proposed):
    fields = dict(repository=repo, number=number, base=base, old=old, proposed=proposed)
    payload = json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(payload.encode("ascii")).hexdigest()


class ApiError(Exception):
    def __init__(self, status):
        self.status = status


class GitHub:
    def __init__(self, token):
        self.token = token

    def request(self, method, path, body=None):
        # HTTPSConnection uses a fixed host and does not follow redirects.
        connection = http.client.HTTPSConnection("api.github.com", timeout=10)
        try:
            headers = {
                "Authorization": "Bearer " + self.token,
                "Accept": "application/vnd.github+json",
                "User-Agent": "falcosidekick-pr-title-2x",
                "X-GitHub-Api-Version": "2022-11-28",
            }
            if body is not None:
                headers["Content-Type"] = "application/json"
                body = json.dumps(body).encode("ascii")
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            if not 200 <= response.status < 300:
                raise ApiError(response.status)
            return json.loads(response.read())
        finally:
            connection.close()


def read_api(api, path, body=None):
    method = "GET" if body is None else "POST"
    try:
        return api.request(method, path, body)
    except TimeoutError:
        pass
    except ApiError as error:
        if not 500 <= error.status < 600:
            raise
    return api.request(method, path, body)


def nested(value, *keys):
    for key in keys:
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return value


def valid_number(number):
    return type(number) is int and number > 0


def pull_state(pull, number):
    returned_number = nested(pull, "number")
    if not valid_number(returned_number) or returned_number != number:
        raise ValueError
    title, base, state = pull.get("title"), nested(pull, "base", "ref"), pull.get("state")
    if not isinstance(title, str) or not isinstance(base, str) or not base:
        raise ValueError
    if state not in ("open", "closed"):
        raise ValueError
    return state, base, title


def report(outcome, detail=""):
    prefix = {
        "deferred": "::notice::",
        "raced": "::notice::",
        "bot-denied": "::warning::",
        "failed": "::error::",
    }.get(outcome, "")
    print(prefix + outcome + (": " + detail if detail else ""))
    return int(outcome == "failed")


def left_release(api, repo, number):
    owner, name = repo.split("/")
    cursor = None
    seen = set()
    try:
        while True:
            result = read_api(api, "/graphql", {
                "query": HISTORY_QUERY,
                "variables": dict(owner=owner, name=name, number=number, cursor=cursor),
            })
            items = nested(result, "data", "repository", "pullRequest", "timelineItems")
            if not items or result.get("errors"):
                break
            if any(nested(node, "previousRefName") == RELEASE for node in items["nodes"]):
                return True, ""
            page = items["pageInfo"]
            if page["hasNextPage"] is not True:
                break
            cursor = page["endCursor"]
            if not isinstance(cursor, str) or not cursor or cursor in seen:
                break
            seen.add(cursor)
    except ApiError as error:
        return False, "transition history HTTP " + str(error.status)
    except (OSError, http.client.HTTPException, KeyError, TypeError, ValueError):
        pass
    return False, "no transition proof"


def candidate(api, repo, number, snapshot, dispatched):
    state, base, title = snapshot
    if state != "open":
        return None, "unchanged"
    proposed, reason = normalize(title, base)
    if proposed == title:
        return None, reason
    if dispatched and base != RELEASE:
        proven, reason = left_release(api, repo, number)
        if not proven:
            return None, reason
    return (base, title, proposed), "candidate"


def open_pulls(api, path):
    page = 1
    while True:
        pulls = read_api(api, path + "?state=open&per_page=100&page=" + str(page))
        if not isinstance(pulls, list):
            raise ValueError
        if not pulls:
            return
        yield from pulls
        page += 1


def preview(api, path, repo, number, summary_path):
    pulls = open_pulls(api, path) if number is None else [read_api(api, path + "/" + str(number))]
    rows = [
        "<table><thead><tr><th>PR</th><th>Base</th><th>Old title</th>"
        "<th>Proposed title</th><th>Digest</th></tr></thead><tbody>"
    ]
    for pull in pulls:
        pull_number = nested(pull, "number") if number is None else number
        snapshot = pull_state(pull, pull_number)
        change, reason = candidate(api, repo, pull_number, snapshot, True)
        if change is None:
            if reason != "unchanged":
                report("deferred", "PR " + str(pull_number) + ": " + reason)
            continue
        base, old, proposed = change
        digest = preview_digest(repo, pull_number, base, old, proposed)
        # Keep control characters inside the HTML block in the Markdown summary.
        cells = [re.sub(r"[\x00-\x1f\x7f]", lambda char: "&#" + str(ord(char[0])) + ";",
                        html.escape(value)) for value in (base, old, proposed)]
        rows.append(
            "<tr><td>" + str(pull_number) + "</td>"
            + "".join("<td><pre>" + cell + "</pre></td>" for cell in cells)
            + "<td><code>" + digest + "</code></td></tr>"
        )
    rows.append("</tbody></table>")
    with open(summary_path, "a", encoding="utf-8") as summary:
        summary.write("\n".join(rows) + "\n")
    return 0


def write_title(api, path, repo, number, change, expected, bot_event):
    base, old, proposed = change
    for attempt in range(2):
        state, live_base, live_title = pull_state(read_api(api, path), number)
        if state != "open" or live_base != base:
            return report("raced", "PR state or base changed")
        if attempt and live_title == proposed:
            return report("written", "title confirmed after timeout")
        if live_title != old:
            return report("raced", "title changed")
        if prow_wip(live_title) != prow_wip(proposed):
            return report("deferred", "Prow WIP state would change")
        if expected and preview_digest(repo, number, live_base, live_title, proposed) != expected:
            return report("raced", "preview digest changed")
        try:
            api.request("PATCH", path, {"title": proposed})
        except TimeoutError:
            if attempt:
                return report("failed", "PATCH timed out twice")
        except ApiError as error:
            if error.status == 403 and bot_event:
                return report("bot-denied", "PATCH HTTP 403. Bot acceptance failed. "
                              "Use workflow dispatch to preview and repair this PR.")
            raise
        else:
            return report("written")


def run(api, environ):
    with open(environ["GITHUB_EVENT_PATH"], encoding="utf-8") as event_file:
        event = json.load(event_file)
    if (environ.get("GITHUB_REF") != "refs/heads/master"
            or nested(event, "repository", "default_branch") != "master"):
        return report("unchanged", "outside default master ref")
    repo = environ["GITHUB_REPOSITORY"]
    if not re.fullmatch(r"[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+", repo):
        raise ValueError

    event_name = environ.get("GITHUB_EVENT_NAME")
    dispatched = event_name == "workflow_dispatch"
    expected, mode, leaving_release = "", "", False
    if dispatched:
        scope = nested(event, "inputs", "scope")
        mode = nested(event, "inputs", "mode")
        expected = nested(event, "inputs", "expected")
        if expected is None:
            expected = ""
        if (mode not in ("preview", "apply") or not isinstance(scope, str)
                or not isinstance(expected, str) or not re.fullmatch(r"(?:[0-9a-fA-F]{64})?", expected)):
            raise ValueError
        if scope == "all":
            number = None
        elif re.fullmatch(r"[1-9][0-9]*", scope):
            number = int(scope)
        else:
            raise ValueError
        expected = expected.lower()
        if mode == "apply" and (number is None or not expected):
            raise ValueError
    elif event_name == "pull_request_target":
        number = nested(event, "number")
        new_base = nested(event, "pull_request", "base", "ref")
        old_base = nested(event, "changes", "base", "ref", "from")
        action = nested(event, "action")
        if not valid_number(number) or not isinstance(new_base, str) or not new_base:
            raise ValueError
        if action not in ("opened", "reopened", "edited"):
            return report("unchanged", "unhandled event")
        retargeted = (action == "edited" and isinstance(old_base, str)
                      and bool(old_base) and old_base != new_base)
        leaving_release = retargeted and old_base == RELEASE
        if new_base != RELEASE and not leaving_release:
            return report("unchanged", "outside release scope")
        if action == "edited" and not retargeted and not isinstance(nested(event, "changes", "title", "from"), str):
            return report("unchanged", "no title or base edit")
    else:
        return report("unchanged", "unhandled event")

    api = GitHub(environ["GH_TOKEN"]) if api is None else api
    path = "/repos/" + repo + "/pulls"
    if mode == "preview":
        return preview(api, path, repo, number, environ["GITHUB_STEP_SUMMARY"])

    path += "/" + str(number)
    snapshot = pull_state(read_api(api, path), number)
    _, base, _ = snapshot
    if not dispatched and base != RELEASE and not leaving_release:
        return report("unchanged", "live base outside release scope")
    change, reason = candidate(api, repo, number, snapshot, dispatched)
    if change is None:
        if reason == "unchanged":
            return report("unchanged")
        return report("deferred", "PR " + str(number) + ": " + reason)
    if expected and preview_digest(repo, number, *change) != expected:
        return report("raced", "preview digest changed")
    bot_event = not dispatched and environ.get("GITHUB_ACTOR") == "dependabot[bot]"
    return write_title(api, path, repo, number, change, expected, bot_event)


def main(api=None, environ=None):
    try:
        return run(api, os.environ if environ is None else environ)
    except ApiError as error:
        return report("failed", "API HTTP " + str(error.status))
    except TimeoutError:
        return report("failed", "API read timed out")
    except Exception:
        # Exception details can include titles, refs, or request data.
        return report("failed", "invalid input, response, or transport failure")


if __name__ == "__main__":
    raise SystemExit(main())
