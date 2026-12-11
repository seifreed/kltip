"""Actor profile commands."""

from kltip.cli.arguments import Subparsers, add_paging, command, group, non_empty


def register(subparsers: Subparsers) -> None:
    actors = group(subparsers, "actors", "Actor profiles")
    listing = command(
        actors, "list", "List actors", lambda c, a: c.actors.list(skip=a.skip, count=a.count)
    )
    add_paging(listing)
    get = command(actors, "get", "Get an actor profile", lambda c, a: c.actors.get(a.actor_id))
    get.add_argument("actor_id", type=non_empty)
    samples = command(
        actors,
        "samples",
        "List samples related to an actor",
        lambda c, a: c.actors.related_samples(a.actor_id, skip=a.skip, count=a.count),
    )
    samples.add_argument("actor_id", type=non_empty)
    add_paging(samples)
