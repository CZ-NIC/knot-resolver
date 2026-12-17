from knot_resolver.exceptions import KresError


class KresManagerBaseError(KresError):
    """Base class for all errors used in the manager module."""


class KresKafkaClientError(KresManagerBaseError):
    pass
