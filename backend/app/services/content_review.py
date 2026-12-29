"""Synthetic metadata only. Never resolve addresses or retrieve links."""

import re
from urllib.parse import urlsplit

from pydantic import Field, SecretStr

from app.schemas.identity import StrictModel


class Message(StrictModel):
    sender: str = Field(max_length=253, pattern=r"^[A-Za-z0-9.-]+$")
    reply: str = Field(default="", max_length=253, pattern=r"^[A-Za-z0-9.-]*$")
    subject: SecretStr = Field(max_length=200)
    link: SecretStr = Field(max_length=1000)
    attachment: str = Field(default="", pattern=r"^[a-zA-Z0-9]{0,10}$")


def review(message: Message):
    flags = []
    sender = message.sender.lower().rstrip(".")
    if message.reply and message.reply.lower().rstrip(".") != sender:
        flags.append("Reply domain differs from sender")
    if re.search(
        r"urgent|suspend|password|verify|wire transfer|immediately",
        message.subject.get_secret_value(),
        re.I,
    ):
        flags.append("Urgency or account request")
    if message.attachment.lower() in {"exe", "scr", "js", "vbs", "xlsm", "docm", "lnk", "iso"}:
        flags.append("Executable or macro-capable attachment")
    if link := message.link.get_secret_value():
        try:
            url = urlsplit(link)
            host = (url.hostname or "").rstrip(".")
            if (
                url.scheme != "https"
                or not host
                or url.username is not None
                or url.port not in (443, None)
                or "xn--" in host
                or not host.isascii()
            ):
                flags.append("Unusual link format")
            if host != sender and not host.endswith("." + sender):
                flags.append("Link domain differs from sender")
        except ValueError:
            flags.append("Malformed link")
    return dict(
        kind="email",
        state="review" if flags else "no heuristic match",
        signals=flags,
        advice="Verify independently before opening links or attachments.",
    )
