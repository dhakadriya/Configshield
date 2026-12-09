from . import linux, web
from .base import Collection, CollectorError

COLLECTORS = {"web": web.collect, "linux": linux.collect}


def collect(asset) -> Collection:
    try:
        fn = COLLECTORS[asset.type]
    except KeyError:
        raise CollectorError(f"no collector for asset type '{asset.type}'") from None
    return fn(asset)


__all__ = ["Collection", "CollectorError", "collect", "COLLECTORS"]
