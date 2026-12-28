class AppFailure(Exception):
    """An error whose message is safe to show to the client."""

    def __init__(self, message, status=400):
        super().__init__(message)
        self.message = message
        self.status = status
