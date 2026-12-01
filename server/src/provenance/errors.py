"""Error type for the Provenance server."""


class ProvenanceError(Exception):
    """Raised for bad arguments and unusable inputs."""

    def __init__(self, message):
        super().__init__(message)
        self.message = message
