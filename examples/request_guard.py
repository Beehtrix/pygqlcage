"""Framework-neutral HTTP request guard example."""

from pygqlcage import GqlCageError, guard_graphql_request

body = b'{"query":"query Viewer($id: ID) { viewer(id: $id) { id } }","variables":{"id":"1"}}'

try:
    report = guard_graphql_request(body)
except GqlCageError as error:
    print("rejected:", error.code, error.reason)
else:
    print("accepted with cost:", report.stats.cost)
