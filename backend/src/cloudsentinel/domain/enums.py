"""Strongly typed domain enumerations."""

from enum import StrEnum


class Severity(StrEnum):
    """Security finding and attack path severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"

    @property
    def rank(self) -> int:
        """Numeric sort rank (higher is more severe)."""
        return {
            Severity.CRITICAL: 5,
            Severity.HIGH: 4,
            Severity.MEDIUM: 3,
            Severity.LOW: 2,
            Severity.INFORMATIONAL: 1,
        }[self]


class Confidence(StrEnum):
    """Distinguishes confirmed misconfigurations from potential/heuristic risks."""

    CONFIRMED = "confirmed"
    POTENTIAL = "potential"


class FindingCategory(StrEnum):
    """Logical security domain for a detection rule."""

    IAM = "iam"
    NETWORK = "network"
    STORAGE = "storage"
    COMPUTE = "compute"
    DATABASE = "database"
    SERVERLESS = "serverless"


class FindingStatus(StrEnum):
    """Analyst triage lifecycle state of a finding."""

    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class ResourceType(StrEnum):
    """Supported AWS resource types plus virtual threat-origin nodes."""

    # 12 core AWS infrastructure types (Module A)
    EC2_INSTANCE = "ec2_instance"
    EBS_VOLUME = "ebs_volume"
    SECURITY_GROUP = "security_group"
    VPC = "vpc"
    SUBNET = "subnet"
    INTERNET_GATEWAY = "internet_gateway"
    ROUTE_TABLE = "route_table"
    IAM_USER = "iam_user"
    IAM_ROLE = "iam_role"
    IAM_POLICY = "iam_policy"
    S3_BUCKET = "s3_bucket"
    RDS_INSTANCE = "rds_instance"
    LAMBDA_FUNCTION = "lambda_function"

    # Virtual external threat entry nodes used in attack-path graphs
    INTERNET = "internet"
    EXTERNAL_ACCOUNT = "external_account"

    @classmethod
    def core_aws_types(cls) -> frozenset["ResourceType"]:
        """All discoverable AWS infrastructure resource types."""
        return frozenset(
            {
                cls.EC2_INSTANCE,
                cls.EBS_VOLUME,
                cls.SECURITY_GROUP,
                cls.VPC,
                cls.SUBNET,
                cls.INTERNET_GATEWAY,
                cls.ROUTE_TABLE,
                cls.IAM_USER,
                cls.IAM_ROLE,
                cls.IAM_POLICY,
                cls.S3_BUCKET,
                cls.RDS_INSTANCE,
                cls.LAMBDA_FUNCTION,
            }
        )


class EdgeType(StrEnum):
    """Directed relationship types separating structural topology from exploitable transitions."""

    # Structural topology edges (never traversed directly as exploit steps)
    IN_VPC = "IN_VPC"
    IN_SUBNET = "IN_SUBNET"
    ATTACHED_TO = "ATTACHED_TO"
    MEMBER_OF_SG = "MEMBER_OF_SG"
    ROUTES_TO = "ROUTES_TO"
    ASSOCIATED_ROUTE_TABLE = "ASSOCIATED_ROUTE_TABLE"
    USES_EXECUTION_ROLE = "USES_EXECUTION_ROLE"

    # Explicitly conditioned exploitable transition edges
    EXPOSES_TO_INTERNET = "EXPOSES_TO_INTERNET"
    CAN_REACH_NETWORK = "CAN_REACH_NETWORK"
    ASSUMES_INSTANCE_PROFILE = "ASSUMES_INSTANCE_PROFILE"
    CAN_ASSUME_ROLE = "CAN_ASSUME_ROLE"
    GRANTS_POLICY = "GRANTS_POLICY"
    ALLOWS_ACTION_ON = "ALLOWS_ACTION_ON"
    CAN_ESCALATE_TO = "CAN_ESCALATE_TO"
    CAN_READ_BUCKET = "CAN_READ_BUCKET"
    CAN_ACCESS_DB = "CAN_ACCESS_DB"

    @property
    def is_exploitable_type(self) -> bool:
        """Whether this edge type represents a security-relevant exploitable transition."""
        return self in {
            EdgeType.EXPOSES_TO_INTERNET,
            EdgeType.CAN_REACH_NETWORK,
            EdgeType.ASSUMES_INSTANCE_PROFILE,
            EdgeType.CAN_ASSUME_ROLE,
            EdgeType.GRANTS_POLICY,
            EdgeType.ALLOWS_ACTION_ON,
            EdgeType.CAN_ESCALATE_TO,
            EdgeType.CAN_READ_BUCKET,
            EdgeType.CAN_ACCESS_DB,
        }


class ConditionStatus(StrEnum):
    """Verification state of a graph edge's exploitation preconditions."""

    STRUCTURAL = "structural"
    CONFIRMED = "confirmed"
    CONDITIONAL = "conditional"


class Sensitivity(StrEnum):
    """Business/data sensitivity tier of an infrastructure asset."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class EnvironmentMode(StrEnum):
    """Operating mode of a scanned environment."""

    DEMO = "demo"
    AWS = "aws"


class ScanStatus(StrEnum):
    """Execution status of a posture scan."""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    COMPLETED_WITH_WARNINGS = "completed_with_warnings"
    FAILED = "failed"


class UserRole(StrEnum):
    """Role-based access control levels."""

    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"
