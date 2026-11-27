"""Basic pygqlcage audit example."""

from pygqlcage import audit_graphql, validate_graphql

safe_query = "{ viewer { id name } }"
report = audit_graphql(safe_query)
print("safe:", report.safe)
print("cost:", report.stats.cost)

validate_graphql(safe_query)

unsafe = audit_graphql("{ __schema { types { name } } }")
for finding in unsafe.findings:
    print(finding.code, finding.message)
