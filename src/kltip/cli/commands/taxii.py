"""TAXII 2.1 collection commands."""

import argparse
from functools import partial
from typing import Any

from kltip.cli.arguments import Subparsers, add_limit, command, group, non_empty
from kltip.client import AsyncKLTipClient


async def _page(client: AsyncKLTipClient, args: argparse.Namespace, *, manifest: bool) -> Any:
    fetch = client.taxii.manifest if manifest else client.taxii.objects
    return await fetch(
        args.collection_id,
        added_after=args.added_after,
        limit=args.limit,
        next_page=args.next,
        match_id=args.match_id,
        match_type=args.match_type,
    )


def register(subparsers: Subparsers) -> None:
    taxii = group(subparsers, "taxii", "TAXII 2.1 collections")
    command(taxii, "discovery", "Get discovery information", lambda c, a: c.taxii.discovery())
    command(taxii, "root", "Get the API root", lambda c, a: c.taxii.api_root())
    command(taxii, "collections", "List collections", lambda c, a: c.taxii.collections())
    collection = command(
        taxii,
        "collection",
        "Get collection metadata",
        lambda c, a: c.taxii.collection(a.collection_id),
    )
    collection.add_argument("collection_id", type=non_empty)
    for name, manifest in (("objects", False), ("manifest", True)):
        paged = command(
            taxii, name, f"Get the {name} of a collection", partial(_page, manifest=manifest)
        )
        paged.add_argument("collection_id", type=non_empty)
        paged.add_argument("--added-after", type=non_empty, help="RFC 3339 timestamp")
        add_limit(paged)
        paged.add_argument(
            "--next", type=non_empty, help="pagination token from a previous response"
        )
        paged.add_argument("--match-id", type=non_empty, help="filter by STIX object id")
        paged.add_argument(
            "--match-type", type=non_empty, help="filter by STIX object type, e.g. indicator"
        )
    obj = command(
        taxii,
        "object",
        "Get an object by id",
        lambda c, a: c.taxii.object(a.collection_id, a.object_id),
    )
    obj.add_argument("collection_id", type=non_empty)
    obj.add_argument("object_id", type=non_empty)
