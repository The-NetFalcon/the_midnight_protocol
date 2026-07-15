"""
Output sinks for ingested records.

JSONLSink works today with zero extra infrastructure. KafkaSink and
ElasticsearchSink are stubbed with the exact interface you'll need —
fill in the client calls once those services are running, and nothing
upstream (importer, live capture, flow tracker) needs to change.
"""

from abc import ABC, abstractmethod
import json
from .models import PacketRecord, FlowRecord


class OutputSink(ABC):
    @abstractmethod
    def write_packet(self, record: PacketRecord) -> None: ...

    @abstractmethod
    def write_flow(self, record: FlowRecord) -> None: ...

    def close(self) -> None:
        pass


class JSONLSink(OutputSink):
    """Writes packets and flows to two newline-delimited JSON files.
    Good enough to feed Elasticsearch's bulk API later, or just to inspect
    output directly during development."""

    def __init__(self, packets_path: str, flows_path: str):
        self._packets_f = open(packets_path, "w")
        self._flows_f = open(flows_path, "w")

    def write_packet(self, record: PacketRecord) -> None:
        self._packets_f.write(record.to_json() + "\n")

    def write_flow(self, record: FlowRecord) -> None:
        self._flows_f.write(record.to_json() + "\n")

    def close(self) -> None:
        self._packets_f.close()
        self._flows_f.close()


class KafkaSink(OutputSink):
    """Stub for the Kafka streaming path mentioned in your stack.
    Install `kafka-python` or `confluent-kafka` and fill in __init__/produce."""

    def __init__(self, bootstrap_servers: str, packets_topic: str, flows_topic: str):
        self.bootstrap_servers = bootstrap_servers
        self.packets_topic = packets_topic
        self.flows_topic = flows_topic
        raise NotImplementedError(
            "Wire up a Kafka producer here, e.g.:\n"
            "  from kafka import KafkaProducer\n"
            "  self.producer = KafkaProducer(bootstrap_servers=bootstrap_servers,\n"
            "                                value_serializer=lambda v: json.dumps(v).encode())\n"
            "then in write_packet: self.producer.send(self.packets_topic, record.to_dict())"
        )

    def write_packet(self, record: PacketRecord) -> None:
        raise NotImplementedError

    def write_flow(self, record: FlowRecord) -> None:
        raise NotImplementedError


class ElasticsearchSink(OutputSink):
    """Stub for direct Elasticsearch indexing.
    Install `elasticsearch` and fill in __init__/index calls."""

    def __init__(self, es_url: str, packets_index: str = "packets", flows_index: str = "flows"):
        self.es_url = es_url
        self.packets_index = packets_index
        self.flows_index = flows_index
        raise NotImplementedError(
            "Wire up an Elasticsearch client here, e.g.:\n"
            "  from elasticsearch import Elasticsearch\n"
            "  self.es = Elasticsearch(es_url)\n"
            "then in write_packet: self.es.index(index=self.packets_index, document=record.to_dict())"
        )

    def write_packet(self, record: PacketRecord) -> None:
        raise NotImplementedError

    def write_flow(self, record: FlowRecord) -> None:
        raise NotImplementedError
