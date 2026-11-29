"""Azure Network Security Group v2 connector: validates input and output against typed/models.py."""

from pydantic import ValidationError

from connectors.core.connector import Connector, ConnectorError, get_logger

from .operations import operations
from .typed import OPERATION_MODELS

logger = get_logger('azure-network-security-group-v2')


def _problem(error: ValidationError) -> str:
    parts = []
    for item in error.errors()[:5]:
        where = '.'.join(str(p) for p in item.get('loc', ()))
        parts.append('{0}: {1}'.format(where or 'input', item.get('msg')))
    return '; '.join(parts)


def run_operation(name, config, params, **kwargs):
    """Validate the input, run the handler, validate the output. Used by execute() and the tests."""
    if name not in operations:
        raise ConnectorError('Unknown operation: {0}'.format(name))
    model_in, model_out = OPERATION_MODELS[name]
    try:
        validated = model_in.model_validate(params or {})
    except ValidationError as error:
        raise ConnectorError('Invalid input for {0}: {1}'.format(name, _problem(error)))
    result = operations[name](config, validated.model_dump(), **kwargs)
    try:
        return model_out.model_validate(result).model_dump()
    except ValidationError as error:
        raise ConnectorError('Output of {0} does not match its model: {1}'.format(name, _problem(error)))


class AzureNetworkSecurityGroupV2(Connector):
    def execute(self, config, operation, params, **kwargs):
        logger.info('Executing action {0}'.format(operation))
        return run_operation(operation, config, params, **kwargs)

    def check_health(self, config, **kwargs):
        return run_operation('health_check', config, {})
