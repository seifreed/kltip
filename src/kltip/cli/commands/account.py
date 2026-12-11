"""Licenses, quotas and agreement commands."""

from kltip.cli.arguments import Subparsers, command, group, non_empty


def register(subparsers: Subparsers) -> None:
    account = group(subparsers, "account", "Licenses, quotas and agreements")
    command(account, "licenses", "Show licenses and quotas", lambda c, a: c.account.licenses())
    command(
        account,
        "ai-agreement",
        "Show the AI technology usage agreement",
        lambda c, a: c.account.ai_agreement(),
    )
    command(
        account,
        "ai-agreement-state",
        "Show whether the AI technology usage agreement is accepted",
        lambda c, a: c.account.ai_agreement_state(),
    )
    accept = command(
        account,
        "accept-ai-agreement",
        "Accept the AI technology usage agreement",
        lambda c, a: c.account.accept_ai_agreement(a.agreement_key),
    )
    accept.add_argument(
        "agreement_key", type=non_empty, help="key returned by 'account ai-agreement'"
    )
