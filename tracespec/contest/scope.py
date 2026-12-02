"""Host scope for cross-collector joins in DataCon records."""


def endpoint_scope(directory: str, host: str | None) -> tuple[str, str]:
    """Prefer recorded host identity and resolve a short name only against its export folder."""
    host = host.strip().casefold().rstrip(".") if isinstance(host, str) else ""
    if not host:
        return "directory", directory
    folder = directory.rsplit("/", 1)[-1]
    short, dot, suffix = folder.partition(".")
    return "host", folder if dot and suffix and host == short else host
