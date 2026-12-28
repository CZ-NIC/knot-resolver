from typing import List, Literal, Optional

from knot_resolver.datamodel.types import Float0_65535, IDPattern, IPNetwork, ReadableFile
from knot_resolver.utils.modeling import ConfigSchema


class ViewOptionsSchema(ConfigSchema):
    """
    Configuration options for clients identified by the view.

    ---
    minimize: Send minimum amount of information in recursive queries to enhance privacy.
    dns64: Enable/disable DNS64.
    price_factor: Multiplies rate-limiting and defer prices of operations, use 0 to whitelist.
    fallback: Enable/disable fallback on resolution failure.
    """

    minimize: bool = True
    dns64: bool = True
    price_factor: Float0_65535 = Float0_65535(1.0)
    fallback: bool = True


class ViewSchema(ConfigSchema):
    """
    Configuration parameters that allow you to create personalized policy rules and other.

    ---
    subnets: Identifies the client based on his subnet.  Rule with more precise subnet takes priority.
    dst_subnet: Destination subnet, as an additional condition.
    uuid_file: File containing uuids used to allow users querying over DoH.
    protocols: Transport protocol, as an additional condition.
    tags: Tags to link with other policy rules.
    tags_audit: Internal/tentative.  Additional tags for auditing of policy rules in dnstap output.
    answer: Direct approach how to handle request from clients identified by the view.
    options: Configuration options for clients identified by the view.
    """

    subnets: Optional[List[IPNetwork]] = None
    dst_subnet: Optional[IPNetwork] = None  # could be a list as well, iterated in template
    uuid_file: Optional[ReadableFile] = None
    protocols: Optional[List[Literal["udp53", "tcp53", "dot", "doh", "doq"]]] = None
    tags: Optional[List[IDPattern]] = None
    tags_audit: Optional[List[IDPattern]] = None
    answer: Optional[Literal["allow", "refused", "noanswer"]] = None
    options: ViewOptionsSchema = ViewOptionsSchema()

    def _validate(self) -> None:
        # subnets
        if self.subnets is None and self.uuid_file is None:
            raise ValueError("'subnets' is required unless 'uuid-file' is configured")
        # uuid_file can't do much right now
        if self.uuid_file is not None:
            if self.subnets is not None:
                raise ValueError("'subnets' cannot be configured alongside uuid-file")
            if self.dst_subnet is not None:
                raise ValueError("'dst_subnet' cannot be configured alongside uuid-file")
            if self.protocols is not None and self.protocols is not [ "doh" ]:
                raise ValueError("'protocols' cannot be modified alongside uuid-file")
            if self.options != ViewOptionsSchema():
                raise ValueError("'options' cannot be modified alongside uuid-file")
        # tags/answer
        if bool(self.tags) == bool(self.answer):
            raise ValueError("exactly one of 'tags' and 'answer' must be configured")
