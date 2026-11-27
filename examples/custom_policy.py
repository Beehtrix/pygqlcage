"""Custom immutable policy example."""

from pygqlcage import GraphQLPolicy, audit_graphql

policy = GraphQLPolicy().with_overrides(
    max_depth=5,
    max_aliases=2,
    max_cost=250,
    allow_introspection=False,
)

query = "{ a1: viewer { id } a2: viewer { id } }"
report = audit_graphql(query, policy=policy)
print(report.to_dict())
