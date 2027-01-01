"""Common helpers."""
import datetime as dt


def now_utc() -> dt.datetime:
    """Naive UTC timestamp.

    `datetime.utcnow()` is deprecated in Python 3.12+; switching to tz-aware would change
    the `isoformat()` output in the signature/hash canonical representation and break
    signature compatibility. So we take tz-aware UTC and drop tzinfo to preserve the
    existing (naive) format.
    """
    return dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)


def naive_utc(ts: dt.datetime) -> dt.datetime:
    """The same moment in the form above.

    The database columns hold no time zone. A timestamp that was hashed or compared with one would
    not match what is read back.
    """
    if ts.tzinfo is None:
        return ts
    try:
        return ts.astimezone(dt.timezone.utc).replace(tzinfo=None)
    except OverflowError:  # the very first or last day a datetime can hold
        return ts.replace(tzinfo=None)
