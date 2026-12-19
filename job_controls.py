"""Shared job-control exceptions independent of the durable queue backend."""


class JobCancelled(Exception):
    """Raised at safe stage boundaries after the owner requests cancellation."""


class LeaseLost(Exception):
    """Raised when this worker no longer owns the current job lease."""
