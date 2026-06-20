from pydantic import Field
from pydantic_settings import BaseSettings
from functools import lru_cache


class Settings(BaseSettings):
    app_name: str = "NetForensics"
    environment: str = "development"
    debug: bool = True

    # Database
    database_url: str = "postgresql://forensics:forensics_secret@localhost:5432/netforensics"

    # Redis
    redis_url: str = "redis://localhost:6379/0"

    # Elasticsearch
    elasticsearch_url: str = "http://localhost:9200"
    elasticsearch_index_packets: str = "packets"
    elasticsearch_index_flows: str = "flows"

    # MinIO / Storage
    minio_endpoint: str = "localhost:9000"
    minio_access_key: str = "forensics"
    minio_secret_key: str = "forensics_secret"
    minio_bucket_pcap: str = "pcap-files"
    minio_bucket_reports: str = "reports"
    minio_secure: bool = False

    # Auth
    secret_key: str = "change_this_in_production_super_secret_key"
    algorithm: str = "HS256"
    access_token_expire_minutes: int = 480  # 8 hours for investigators

    # Packet capture
    pcap_storage_path: str = "/home/mahaveer/kanad-hackathon/backend/pcap_store"
    max_pcap_size_mb: int = 500
    capture_buffer_size: int = 65536
    default_capture_interface: str = "eth0"

    # Detection thresholds
    port_scan_threshold: int = 20          # unique ports in window
    brute_force_threshold: int = 10        # failed auths in window
    dns_tunnel_entropy_threshold: float = 3.5
    dns_tunnel_query_length_threshold: int = 50
    exfil_bytes_threshold: int = 10_000_000  # 10MB outbound
    beaconing_interval_variance: float = 0.1
    icmp_payload_threshold: int = 100
    ddos_pps_threshold: int = 1000

    # ML
    ml_models_path: str = Field(default="./app/ml/saved_models", alias="MODEL_STORE_PATH", validation_alias="MODEL_STORE_PATH")
    anomaly_contamination: float = 0.05
    ml_batch_size: int = 1000

    class Config:
        env_file = ".env"
        extra = "ignore"


@lru_cache()
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
