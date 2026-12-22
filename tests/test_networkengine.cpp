// Copyright (c) 2014-2026 Savoir-faire Linux Inc.
// SPDX-License-Identifier: MIT

#include "test_networkengine.h"

#ifdef _MSC_VER

namespace test {
CPPUNIT_TEST_SUITE_REGISTRATION(NetworkEngineTester);

void
NetworkEngineTester::setUp()
{}

void
NetworkEngineTester::tearDown()
{}

void
NetworkEngineTester::testDisabledOnMsvc()
{
    CPPUNIT_ASSERT(true);
}

} // namespace test

#else

#include <any>
#include <mutex>

#ifdef _WIN32
#ifdef opendht_EXPORTS
#undef opendht_EXPORTS
#endif
#endif

#include "opendht/node.h"
#include "opendht/network_engine.h"
#include "opendht/network_utils.h"
#include "opendht/utils.h"
#include "opendht/value.h"

#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wkeyword-macro"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wpedantic"
#endif
#define private public
#include "opendht/dht.h"
#undef private
#if defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

#include "../src/parsed_message.h"
#include "../src/search.h"

// Hack to test internal classes
#include "../src/op_cache.cpp"
#include "../src/routing_table.cpp"
#include "../src/dht.cpp"
#include "../src/node.cpp"
#include "../src/node_cache.cpp"
#include "../src/network_engine.cpp"

#include <string>

namespace test {
CPPUNIT_TEST_SUITE_REGISTRATION(NetworkEngineTester);

using namespace dht;
using namespace dht::net;

static constexpr size_t TEST_MTU {1280};

class TestDatagramSocket : public net::DatagramSocket
{
public:
    explicit TestDatagramSocket(bool ipv6 = false)
        : ipv6_(ipv6)
    {
        bound_.setFamily(AF_INET);
        bound_.setLoopback();
        bound_.setPort(4222);
        if (ipv6_) {
            bound6_.setFamily(AF_INET6);
            bound6_.setLoopback();
            bound6_.setPort(4222);
        }
    }

    int sendTo(const SockAddr& dest, const uint8_t* data, size_t size, bool replied) override
    {
        sends.emplace_back(SentPacket {dest, Blob(data, data + size), replied});
        return 0;
    }

    bool hasIPv4() const override { return true; }
    bool hasIPv6() const override { return ipv6_; }
    const SockAddr& getBoundRef(sa_family_t family = AF_UNSPEC) const override
    {
        return family == AF_INET6 && ipv6_ ? bound6_ : bound_;
    }
    void stop() override {}

    struct SentPacket
    {
        SockAddr dest;
        Blob data;
        bool replied;
    };

    SockAddr bound_;
    std::vector<SentPacket> sends {};

private:
    const bool ipv6_;
    SockAddr bound6_;
};

class IPv6OnlyDatagramSocket : public TestDatagramSocket
{
public:
    IPv6OnlyDatagramSocket()
        : TestDatagramSocket(true)
    {}
    bool hasIPv4() const override { return false; }
};

static Blob
serializeValue(const std::string& data)
{
    auto val = std::make_shared<Value>((const uint8_t*) data.data(), data.size());
    return packMsg(val);
}

static Blob
makeReplyHeaderPacketBlob(const InfoHash& id, Tid tid, const std::vector<size_t>& valueSizes)
{
    msgpack::sbuffer buffer;
    msgpack::packer<msgpack::sbuffer> pk(&buffer);

    pk.pack_map(3);
    pk.pack(KEY_R);
    pk.pack_map(2);
    pk.pack(KEY_REQ_ID);
    pk.pack(id);
    pk.pack(KEY_REQ_VALUES);
    pk.pack_array(valueSizes.size());
    for (const auto& size : valueSizes)
        pk.pack(size);
    pk.pack(KEY_TID);
    pk.pack(tid);
    pk.pack(KEY_Y);
    pk.pack(KEY_R);

    return {buffer.data(), buffer.data() + buffer.size()};
}

static Blob
makeValueDataPacketBlob(Tid tid, unsigned index, size_t offset, const Blob& data)
{
    msgpack::sbuffer buffer;
    msgpack::packer<msgpack::sbuffer> pk(&buffer);

    pk.pack_map(3);
    pk.pack(KEY_Y);
    pk.pack(KEY_V);
    pk.pack(KEY_TID);
    pk.pack(tid);
    pk.pack(KEY_V);
    pk.pack_map(1);
    pk.pack(index);
    pk.pack_map(2);
    pk.pack("o");
    pk.pack(offset);
    pk.pack("d");
    pk.pack_bin(data.size());
    pk.pack_bin_body((const char*) data.data(), data.size());

    return {buffer.data(), buffer.data() + buffer.size()};
}

static Blob
makeListenPacketBlob(const InfoHash& id, const InfoHash& hash, Tid tid, Tid socketId, const Blob& token)
{
    msgpack::sbuffer buffer;
    msgpack::packer<msgpack::sbuffer> pk(&buffer);

    pk.pack_map(4);
    pk.pack(KEY_A);
    pk.pack_map(5);
    pk.pack(KEY_REQ_ID);
    pk.pack(id);
    pk.pack(KEY_VERSION);
    pk.pack(1);
    pk.pack(KEY_REQ_H);
    pk.pack(hash);
    pk.pack(KEY_REQ_TOKEN);
    packToken(pk, token);
    pk.pack(KEY_REQ_SID);
    pk.pack(socketId);
    pk.pack(KEY_Q);
    pk.pack(QUERY_LISTEN);
    pk.pack(KEY_TID);
    pk.pack(tid);
    pk.pack(KEY_Y);
    pk.pack(KEY_Q);

    return {buffer.data(), buffer.data() + buffer.size()};
}

static SockAddr
makeIPv4(const char* ip, in_port_t port)
{
    SockAddr addr;
    addr.setFamily(AF_INET);
    addr.setAddress(ip);
    addr.setPort(port);
    return addr;
}

static net::NetworkEngine
makeEngine(std::unique_ptr<TestDatagramSocket>&& socket,
           Scheduler& scheduler,
           InfoHash& myid,
           std::mt19937_64& rd,
           int& onNewNodeCalls)
{
    net::NetworkConfig config {};
    config.max_req_per_sec = -1;
    config.max_peer_req_per_sec = -1;
    return net::NetworkEngine(
        myid,
        config,
        std::move(socket),
        {},
        rd,
        scheduler,
        [](Sp<net::Request>, net::DhtProtocolException) {},
        [&onNewNodeCalls](const Sp<Node>&, int) { ++onNewNodeCalls; },
        [](const InfoHash&, const SockAddr&) {},
        [](Sp<Node>) { return net::RequestAnswer {}; },
        [](Sp<Node>, const InfoHash&, want_t) { return net::RequestAnswer {}; },
        [](Sp<Node>, const InfoHash&, want_t, const Query&) { return net::RequestAnswer {}; },
        [](Sp<Node>, const InfoHash&, const Blob&, Tid, const Query&, int) { return net::RequestAnswer {}; },
        [](Sp<Node>, const InfoHash&, const Blob&, const std::vector<Sp<Value>>&, const time_point&) {
            return net::RequestAnswer {};
        },
        [](Sp<Node>, const InfoHash&, const Blob&, const Value::Id&) { return net::RequestAnswer {}; });
}

static Sp<Node>
addPendingGetRequest(net::NetworkEngine& engine, const InfoHash& id, const SockAddr& addr, Tid tid)
{
    auto node = engine.insertNode(id, addr);
    auto request = std::make_shared<net::Request>(
        MessageType::GetValues,
        tid,
        node,
        Blob {},
        [](const net::Request&, ParsedMessage&&) {},
        [](const net::Request&, bool) {});
    node->requested(request);
    return node;
}

void
NetworkEngineTester::setUp()
{}

void
NetworkEngineTester::tearDown()
{}

void
NetworkEngineTester::testCompletesPartialSessionWithDataBeforeHeader()
{
    Scheduler scheduler;
    std::mt19937_64 rd(0);
    InfoHash myid = InfoHash::getRandom(rd);
    InfoHash remoteId = InfoHash::getRandom(rd);
    int onNewNodeCalls = 0;
    auto engine = makeEngine(std::make_unique<TestDatagramSocket>(), scheduler, myid, rd, onNewNodeCalls);

    auto serialized = serializeValue("fragment before header");
    auto from = makeIPv4("127.0.0.2", 5000);
    addPendingGetRequest(engine, remoteId, from, 99);
    auto initialOnNewNodeCalls = onNewNodeCalls;
    auto fragment = makeValueDataPacketBlob(99, 0, 0, serialized);
    auto header = makeReplyHeaderPacketBlob(remoteId, 99, {serialized.size()});

    engine.processMessage(fragment.data(), fragment.size(), from);
    CPPUNIT_ASSERT_EQUAL((size_t) 1, engine.getPartialCount());
    CPPUNIT_ASSERT_EQUAL(initialOnNewNodeCalls, onNewNodeCalls);

    engine.processMessage(header.data(), header.size(), from);

    CPPUNIT_ASSERT_EQUAL((size_t) 0, engine.getPartialCount());
    CPPUNIT_ASSERT(onNewNodeCalls > initialOnNewNodeCalls);
}

void
NetworkEngineTester::testBuffersLargeValueBeforeHeader()
{
    Scheduler scheduler;
    std::mt19937_64 rd(8);
    InfoHash myid = InfoHash::getRandom(rd);
    InfoHash remoteId = InfoHash::getRandom(rd);
    int onNewNodeCalls = 0;
    auto engine = makeEngine(std::make_unique<TestDatagramSocket>(), scheduler, myid, rd, onNewNodeCalls);

    auto serialized = serializeValue(std::string(57 * 1024, 'l'));
    auto from = makeIPv4("127.0.0.2", 5008);
    addPendingGetRequest(engine, remoteId, from, 101);
    auto initialOnNewNodeCalls = onNewNodeCalls;
    for (size_t offset = 0; offset < serialized.size(); offset += TEST_MTU) {
        auto end = std::min(offset + TEST_MTU, serialized.size());
        Blob data(serialized.begin() + offset, serialized.begin() + end);
        auto fragment = makeValueDataPacketBlob(101, 0, offset, data);
        engine.processMessage(fragment.data(), fragment.size(), from);
    }
    CPPUNIT_ASSERT_EQUAL((size_t) 1, engine.getPartialCount());

    auto header = makeReplyHeaderPacketBlob(remoteId, 101, {serialized.size()});
    engine.processMessage(header.data(), header.size(), from);

    CPPUNIT_ASSERT_EQUAL((size_t) 0, engine.getPartialCount());
    CPPUNIT_ASSERT(onNewNodeCalls > initialOnNewNodeCalls);
}

void
NetworkEngineTester::testIgnoresEmptyPartialData()
{
    Scheduler scheduler;
    std::mt19937_64 rd(7);
    InfoHash myid = InfoHash::getRandom(rd);
    int onNewNodeCalls = 0;
    auto engine = makeEngine(std::make_unique<TestDatagramSocket>(), scheduler, myid, rd, onNewNodeCalls);

    auto packet = makeValueDataPacketBlob(100, 0, 0, {});
    auto from = makeIPv4("127.0.0.2", 5007);
    engine.processMessage(packet.data(), packet.size(), from);

    CPPUNIT_ASSERT_EQUAL((size_t) 0, engine.getPartialCount());
    CPPUNIT_ASSERT_EQUAL(0, onNewNodeCalls);
}

void
NetworkEngineTester::testRejectsUnsolicitedPartialReply()
{
    Scheduler scheduler;
    std::mt19937_64 rd(9);
    InfoHash myid = InfoHash::getRandom(rd);
    InfoHash remoteId = InfoHash::getRandom(rd);
    int onNewNodeCalls = 0;
    auto engine = makeEngine(std::make_unique<TestDatagramSocket>(), scheduler, myid, rd, onNewNodeCalls);

    auto from = makeIPv4("127.0.0.2", 5009);
    auto header = makeReplyHeaderPacketBlob(remoteId, 102, {TEST_MTU});
    engine.processMessage(header.data(), header.size(), from);

    CPPUNIT_ASSERT_EQUAL((size_t) 0, engine.getPartialCount());
    CPPUNIT_ASSERT_EQUAL((size_t) 0, engine.getNodeCacheSize());
}

void
NetworkEngineTester::testDropsMalformedCompletedPartialMessage()
{
    Scheduler scheduler;
    std::mt19937_64 rd(10);
    InfoHash myid = InfoHash::getRandom(rd);
    InfoHash remoteId = InfoHash::getRandom(rd);
    int onNewNodeCalls = 0;
    auto engine = makeEngine(std::make_unique<TestDatagramSocket>(), scheduler, myid, rd, onNewNodeCalls);

    auto from = makeIPv4("127.0.0.2", 5010);
    addPendingGetRequest(engine, remoteId, from, 103);
    Blob malformed {0xc1};
    auto header = makeReplyHeaderPacketBlob(remoteId, 103, {malformed.size()});
    auto fragment = makeValueDataPacketBlob(103, 0, 0, malformed);

    engine.processMessage(header.data(), header.size(), from);
    CPPUNIT_ASSERT_EQUAL((size_t) 1, engine.getPartialCount());
    engine.processMessage(fragment.data(), fragment.size(), from);

    CPPUNIT_ASSERT_EQUAL((size_t) 0, engine.getPartialCount());

    auto earlyFrom = makeIPv4("127.0.0.2", 5011);
    addPendingGetRequest(engine, remoteId, earlyFrom, 104);
    auto earlyHeader = makeReplyHeaderPacketBlob(remoteId, 104, {malformed.size()});
    auto earlyFragment = makeValueDataPacketBlob(104, 0, 0, malformed);

    engine.processMessage(earlyFragment.data(), earlyFragment.size(), earlyFrom);
    CPPUNIT_ASSERT_EQUAL((size_t) 1, engine.getPartialCount());
    engine.processMessage(earlyHeader.data(), earlyHeader.size(), earlyFrom);

    CPPUNIT_ASSERT_EQUAL((size_t) 0, engine.getPartialCount());
}

void
NetworkEngineTester::testCompletesPartialSessionFromSameSource()
{
    Scheduler scheduler;
    std::mt19937_64 rd(1);
    InfoHash myid = InfoHash::getRandom(rd);
    InfoHash remoteId = InfoHash::getRandom(rd);
    int onNewNodeCalls = 0;
    auto engine = makeEngine(std::make_unique<TestDatagramSocket>(), scheduler, myid, rd, onNewNodeCalls);

    std::string data(TEST_MTU * 2 + 64, 'z');
    auto serialized = serializeValue(data);
    auto from = makeIPv4("127.0.0.2", 5001);
    addPendingGetRequest(engine, remoteId, from, 7);
    auto initialOnNewNodeCalls = onNewNodeCalls;
    auto header = makeReplyHeaderPacketBlob(remoteId, 7, {serialized.size()});

    engine.processMessage(header.data(), header.size(), from);
    CPPUNIT_ASSERT_EQUAL((size_t) 1, engine.getPartialCount());

    for (size_t offset = 0; offset < serialized.size(); offset += TEST_MTU) {
        auto end = std::min(offset + TEST_MTU, serialized.size());
        Blob fragment(serialized.begin() + offset, serialized.begin() + end);
        auto packet = makeValueDataPacketBlob(7, 0, offset, fragment);
        engine.processMessage(packet.data(), packet.size(), from);
    }

    CPPUNIT_ASSERT_EQUAL((size_t) 0, engine.getPartialCount());
    CPPUNIT_ASSERT(onNewNodeCalls > initialOnNewNodeCalls);
}

void
NetworkEngineTester::testSeparatesPartialSessionsBySource()
{
    Scheduler scheduler;
    std::mt19937_64 rd(2);
    InfoHash myid = InfoHash::getRandom(rd);
    InfoHash firstRemoteId = InfoHash::getRandom(rd);
    InfoHash secondRemoteId = InfoHash::getRandom(rd);
    int onNewNodeCalls = 0;
    auto engine = makeEngine(std::make_unique<TestDatagramSocket>(), scheduler, myid, rd, onNewNodeCalls);

    auto serialized = serializeValue("same transaction, different peers");
    auto firstFrom = makeIPv4("127.0.0.2", 5002);
    auto secondFrom = makeIPv4("127.0.0.3", 5002);
    addPendingGetRequest(engine, firstRemoteId, firstFrom, 11);
    addPendingGetRequest(engine, secondRemoteId, secondFrom, 11);
    auto initialOnNewNodeCalls = onNewNodeCalls;
    auto firstHeader = makeReplyHeaderPacketBlob(firstRemoteId, 11, {serialized.size()});
    auto secondHeader = makeReplyHeaderPacketBlob(secondRemoteId, 11, {serialized.size()});

    engine.processMessage(firstHeader.data(), firstHeader.size(), firstFrom);
    engine.processMessage(secondHeader.data(), secondHeader.size(), secondFrom);
    CPPUNIT_ASSERT_EQUAL((size_t) 2, engine.getPartialCount());

    auto fragment = makeValueDataPacketBlob(11, 0, 0, serialized);
    engine.processMessage(fragment.data(), fragment.size(), firstFrom);
    CPPUNIT_ASSERT_EQUAL((size_t) 1, engine.getPartialCount());
    engine.processMessage(fragment.data(), fragment.size(), secondFrom);

    CPPUNIT_ASSERT_EQUAL((size_t) 0, engine.getPartialCount());
    CPPUNIT_ASSERT(onNewNodeCalls > initialOnNewNodeCalls);
}

void
NetworkEngineTester::testListenConfirmationCarriesToken()
{
    Scheduler scheduler;
    std::mt19937_64 rd(3);
    InfoHash myid = InfoHash::getRandom(rd);
    InfoHash remoteId = InfoHash::getRandom(rd);
    InfoHash hash = InfoHash::getRandom(rd);
    Blob requestToken {0x01, 0x02, 0x03, 0x04};
    Blob responseToken {0xaa, 0xbb, 0xcc, 0xdd, 0xee};
    int onNewNodeCalls = 0;
    net::NetworkConfig config {};
    config.max_req_per_sec = -1;
    config.max_peer_req_per_sec = -1;

    auto socket = std::make_unique<TestDatagramSocket>();
    auto* socketPtr = socket.get();
    auto engine = net::NetworkEngine(
        myid,
        config,
        std::move(socket),
        {},
        rd,
        scheduler,
        [](Sp<net::Request>, net::DhtProtocolException) {},
        [&onNewNodeCalls](const Sp<Node>&, int) { ++onNewNodeCalls; },
        [](const InfoHash&, const SockAddr&) {},
        [](Sp<Node>) { return net::RequestAnswer {}; },
        [](Sp<Node>, const InfoHash&, want_t) { return net::RequestAnswer {}; },
        [](Sp<Node>, const InfoHash&, want_t, const Query&) { return net::RequestAnswer {}; },
        [responseToken](Sp<Node>, const InfoHash&, const Blob&, Tid, const Query&, int) {
            net::RequestAnswer answer {};
            answer.ntoken = responseToken;
            return answer;
        },
        [](Sp<Node>, const InfoHash&, const Blob&, const std::vector<Sp<Value>>&, const time_point&) {
            return net::RequestAnswer {};
        },
        [](Sp<Node>, const InfoHash&, const Blob&, const Value::Id&) { return net::RequestAnswer {}; });

    auto from = makeIPv4("127.0.0.2", 5003);
    auto packet = makeListenPacketBlob(remoteId, hash, 17, 23, requestToken);

    engine.processMessage(packet.data(), packet.size(), from);

    CPPUNIT_ASSERT_EQUAL((size_t) 1, socketPtr->sends.size());

    const auto& sent = socketPtr->sends.front();
    CPPUNIT_ASSERT(sent.dest == from);

    auto replyObject = msgpack::unpack((const char*) sent.data.data(), sent.data.size());
    ParsedMessage reply;
    reply.msgpack_unpack(replyObject.get());

    CPPUNIT_ASSERT(reply.type == MessageType::Reply);
    CPPUNIT_ASSERT_EQUAL(myid, reply.id);
    CPPUNIT_ASSERT(reply.token == responseToken);
}

void
NetworkEngineTester::testListenConfirmationUpdatesSearchNodeToken()
{
    Config config {};
    config.max_req_per_sec = -1;
    config.max_peer_req_per_sec = -1;

    auto rd = std::make_unique<std::mt19937_64>(6);
    Dht localDht(std::make_unique<TestDatagramSocket>(), config, {}, std::move(rd));

    auto node = std::make_shared<Node>(InfoHash::getRandom(localDht.rd),
                                       makeIPv4("127.0.0.2", 5006),
                                       localDht.rd,
                                       false);
    auto sr = std::make_shared<Dht::Search>();
    auto query = std::make_shared<Query>();
    ValueCallback valueCallback = [](const std::vector<std::shared_ptr<Value>>&, bool) {
        return true;
    };

    sr->id = InfoHash::getRandom(localDht.rd);
    sr->af = AF_INET;
    sr->nextSearchStep = localDht.scheduler.add(time_point::max(), [] {});
    sr->listeners.emplace(1, Dht::Search::SearchListener {query, valueCallback, {}});

    auto searchNode = std::make_unique<Dht::SearchNode>(node);
    auto socketId = node->openSocket([](const Sp<Node>&, net::RequestAnswer&&) {});
    searchNode->listenStatus.emplace(std::piecewise_construct,
                                     std::forward_as_tuple(query),
                                     std::forward_as_tuple(valueCallback, dht::SyncCallback {}, socketId));
    auto* searchNodePtr = sr->nodes.emplace_back(std::move(searchNode)).get();

    CPPUNIT_ASSERT(searchNodePtr->token.empty());
    CPPUNIT_ASSERT(!searchNodePtr->isSynced(localDht.scheduler.time()));

    net::RequestAnswer answer {};
    answer.ntoken = Blob {0xaa, 0xbb, 0xcc, 0xdd};

    localDht.onListenDone(node, answer, sr);

    CPPUNIT_ASSERT(searchNodePtr->token == answer.ntoken);
    /* last_get_reply should NOT be updated by listen confirmation,
       so that periodic find_node requests still refresh the search table. */
    CPPUNIT_ASSERT(searchNodePtr->last_get_reply == time_point::min());
    CPPUNIT_ASSERT(!searchNodePtr->isSynced(localDht.scheduler.time()));
}

void
NetworkEngineTester::testListenReopensSocketAfterNodeExpiration()
{
    Config config {};
    config.max_req_per_sec = -1;
    config.max_peer_req_per_sec = -1;

    auto rd = std::make_unique<std::mt19937_64>(4);
    Dht localDht(std::make_unique<TestDatagramSocket>(), config, {}, std::move(rd));

    auto node = std::make_shared<Node>(InfoHash::getRandom(localDht.rd),
                                       makeIPv4("127.0.0.2", 5004),
                                       localDht.rd,
                                       false);
    auto sr = std::make_shared<Dht::Search>();
    auto query = std::make_shared<Query>();
    ValueCallback valueCallback = [](const std::vector<std::shared_ptr<Value>>&, bool) {
        return true;
    };
    dht::SyncCallback syncCallback {};

    sr->id = InfoHash::getRandom(localDht.rd);
    sr->af = AF_INET;
    sr->listeners.emplace(1, Dht::Search::SearchListener {query, valueCallback, {}});

    auto searchNode = std::make_unique<Dht::SearchNode>(node);
    auto staleSocketId = node->openSocket([](const Sp<Node>&, net::RequestAnswer&&) {});
    auto status = searchNode->listenStatus
                      .emplace(std::piecewise_construct,
                               std::forward_as_tuple(query),
                               std::forward_as_tuple(valueCallback, syncCallback, staleSocketId))
                      .first;
    status->second.req = std::make_shared<net::Request>(net::Request::State::COMPLETED);
    status->second.req->reply_time = time_point::min();

    node->setExpired();
    CPPUNIT_ASSERT(!node->getSocket(staleSocketId));

    auto* searchNodePtr = sr->nodes.emplace_back(std::move(searchNode)).get();
    searchNodePtr->token = Blob {0x42};
    searchNodePtr->last_get_reply = localDht.scheduler.time();

    localDht.searchSynchedNodeListen(sr, *searchNodePtr);

    auto listenIt = searchNodePtr->listenStatus.find(query);
    CPPUNIT_ASSERT(listenIt != searchNodePtr->listenStatus.end());
    CPPUNIT_ASSERT(listenIt->second.req);
    CPPUNIT_ASSERT(listenIt->second.socketId);
    CPPUNIT_ASSERT(listenIt->second.socketId != staleSocketId);
    CPPUNIT_ASSERT(node->getSocket(listenIt->second.socketId));
}

void
NetworkEngineTester::testUnauthorizedListenFlushClearsListenState()
{
    Config config {};
    config.max_req_per_sec = -1;
    config.max_peer_req_per_sec = -1;

    auto rd = std::make_unique<std::mt19937_64>(5);
    Dht localDht(std::make_unique<TestDatagramSocket>(), config, {}, std::move(rd));

    auto node = std::make_shared<Node>(InfoHash::getRandom(localDht.rd),
                                       makeIPv4("127.0.0.2", 5005),
                                       localDht.rd,
                                       false);
    auto sr = std::make_shared<Dht::Search>();
    auto query = std::make_shared<Query>();
    ValueCallback valueCallback = [](const std::vector<std::shared_ptr<Value>>&, bool) {
        return true;
    };
    dht::SyncCallback syncCallback {};

    sr->id = InfoHash::getRandom(localDht.rd);
    sr->af = AF_INET;

    auto searchNode = std::make_unique<Dht::SearchNode>(node);
    auto socketId = node->openSocket([](const Sp<Node>&, net::RequestAnswer&&) {});
    auto listenIt = searchNode->listenStatus
                        .emplace(std::piecewise_construct,
                                 std::forward_as_tuple(query),
                                 std::forward_as_tuple(valueCallback, syncCallback, socketId))
                        .first;
    listenIt->second.req = std::make_shared<net::Request>();
    listenIt->second.refresh = localDht.scheduler.add(localDht.scheduler.time() + std::chrono::seconds(1), [] {});
    searchNode->token = Blob {0x10, 0x11, 0x12};
    searchNode->last_get_reply = localDht.scheduler.time();
    auto* searchNodePtr = sr->nodes.emplace_back(std::move(searchNode)).get();

    localDht.searches(AF_INET).emplace(sr->id, sr);

    auto failingReq = std::make_shared<net::Request>(
        MessageType::Listen,
        node->getNewTid(),
        node,
        Blob {},
        [](const net::Request&, ParsedMessage&&) {},
        [](const net::Request&, bool) {});

    localDht.onError(failingReq,
                     net::DhtProtocolException {net::DhtProtocolException::UNAUTHORIZED,
                                                net::DhtProtocolException::LISTEN_WRONG_TOKEN});

    CPPUNIT_ASSERT(searchNodePtr->token.empty());
    CPPUNIT_ASSERT(searchNodePtr->last_get_reply == time_point::min());

    auto listenStatusIt = searchNodePtr->listenStatus.find(query);
    CPPUNIT_ASSERT(listenStatusIt != searchNodePtr->listenStatus.end());
    CPPUNIT_ASSERT(!listenStatusIt->second.req);
    CPPUNIT_ASSERT(!listenStatusIt->second.refresh);
}

void
NetworkEngineTester::testFailedListenReleasesListeners()
{
    Config config;
    config.max_searches = 1;
    const auto key = InfoHash::get("failed-listen");
    const auto value = std::make_shared<Value>("value");
    unsigned calls = 0;

    // The first search fails, or the second one fails after the first registered a listener.
    for (bool ipv4Registered : {false, true}) {
        Dht node(std::make_unique<TestDatagramSocket>(true), config);
        if (ipv4Registered) {
            node.search(key, AF_INET);
            node.search(InfoHash::get("full IPv6 search table"), AF_INET6);
        } else {
            node.search(InfoHash::get("full IPv4 search table"), AF_INET);
        }

        ValueCallback listener = [&](const std::vector<Sp<Value>>&, bool) {
            ++calls;
            return true;
        };
        CPPUNIT_ASSERT_THROW(node.listen(key, std::move(listener)), DhtException);
        CPPUNIT_ASSERT(node.listeners.empty());
        CPPUNIT_ASSERT(node.store.at(key).local_listeners.empty());
        auto search = node.searches(AF_INET).find(key);
        if (search != node.searches(AF_INET).end())
            for (auto& entry : search->second->listeners)
                entry.second.get_cb({value}, false);
        CPPUNIT_ASSERT_EQUAL(0u, calls);
    }
}

static void
deliverToSearchListeners(Dht& node, sa_family_t af, const InfoHash& key, Value::Id id)
{
    auto value = std::make_shared<Value>("value");
    value->id = id;
    for (auto& entry : node.searches(af).at(key)->listeners)
        entry.second.get_cb({value}, false);
}

void
NetworkEngineTester::testListenOnSingleStackNode()
{
    const auto key = InfoHash::get("single-stack-listen");
    for (sa_family_t af : {AF_INET, AF_INET6}) {
        std::unique_ptr<net::DatagramSocket> socket;
        if (af == AF_INET)
            socket = std::make_unique<TestDatagramSocket>();
        else
            socket = std::make_unique<IPv6OnlyDatagramSocket>();
        Dht node(std::move(socket), Config {});
        unsigned calls = 0;
        auto token = node.listen(key, ValueCallback {[&](const std::vector<Sp<Value>>&, bool) {
                                     ++calls;
                                     return true;
                                 }});
        CPPUNIT_ASSERT(token != 0);
        CPPUNIT_ASSERT(not node.searches(af == AF_INET ? AF_INET6 : AF_INET).count(key));

        deliverToSearchListeners(node, af, key, 1);
        CPPUNIT_ASSERT_EQUAL(1u, calls);
        CPPUNIT_ASSERT(node.cancelListen(key, token));
        deliverToSearchListeners(node, af, key, 2);
        CPPUNIT_ASSERT_EQUAL(1u, calls);
    }
}

void
NetworkEngineTester::testListenStoppedByCachedValue()
{
    const auto key = InfoHash::get("listen-stopped-by-cache");
    Dht node(std::make_unique<TestDatagramSocket>(true), Config {});
    unsigned firstCalls = 0;
    unsigned secondCalls = 0;
    auto first = node.listen(key, ValueCallback {[&](const std::vector<Sp<Value>>&, bool) {
                                 ++firstCalls;
                                 return true;
                             }});
    CPPUNIT_ASSERT(first != 0);
    // Only the IPv6 search has a cached value for the next listener.
    deliverToSearchListeners(node, AF_INET6, key, 1);
    CPPUNIT_ASSERT_EQUAL(1u, firstCalls);

    auto second = node.listen(key, ValueCallback {[&](const std::vector<Sp<Value>>&, bool) {
                                  ++secondCalls;
                                  return false;
                              }});
    CPPUNIT_ASSERT_EQUAL(size_t {0}, second);
    CPPUNIT_ASSERT_EQUAL(1u, secondCalls);
    CPPUNIT_ASSERT_EQUAL(size_t {1}, node.listeners.size());

    // The listener registered on the IPv4 search before the IPv6 stop must be gone.
    deliverToSearchListeners(node, AF_INET, key, 2);
    CPPUNIT_ASSERT_EQUAL(2u, firstCalls);
    CPPUNIT_ASSERT_EQUAL(1u, secondCalls);
}

void
NetworkEngineTester::testListenerCanStopOnExpiration()
{
    unsigned firstExpirations = 0;
    unsigned secondExpirations = 0;
    Dht node(std::make_unique<TestDatagramSocket>(), Config {});
    auto key = InfoHash::get("listen-stopped-by-expiration");
    auto value = std::make_shared<Value>("local");
    value->id = 42;
    node.put(key, value, DoneCallback {}, time_point::max(), true);

    auto first = node.listen(key, ValueCallback {[&](const std::vector<Sp<Value>>&, bool expired) {
                                 if (expired)
                                     ++firstExpirations;
                                 return !expired;
                             }});
    auto second = node.listen(key, ValueCallback {[&](const std::vector<Sp<Value>>&, bool expired) {
                                  if (expired)
                                      ++secondExpirations;
                                  return true;
                              }});
    CPPUNIT_ASSERT(first != 0);
    CPPUNIT_ASSERT(second != 0);

    CPPUNIT_ASSERT(node.cancelPut(key, value->id));
    CPPUNIT_ASSERT_EQUAL(1u, firstExpirations);
    CPPUNIT_ASSERT_EQUAL(1u, secondExpirations);
    CPPUNIT_ASSERT(!node.cancelListen(key, first));
    CPPUNIT_ASSERT(node.cancelListen(key, second));
}

void
NetworkEngineTester::testGetAndQueryReleaseCallbacksOnEarlyStop()
{
    for (bool projected : {false, true}) {
        unsigned resultCalls = 0, doneCalls = 0;
        bool success = false;
        auto resultCapture = std::make_shared<int>();
        auto doneCapture = std::make_shared<int>();
        std::weak_ptr<int> resultLifetime = resultCapture;
        std::weak_ptr<int> doneLifetime = doneCapture;
        auto result = [&, capture = std::move(resultCapture)](const auto&) {
            ++*capture;
            ++resultCalls;
            return false;
        };
        auto done = [&, capture = std::move(doneCapture)](bool ok) {
            ++*capture;
            ++doneCalls;
            success = ok;
        };

        Dht node(std::make_unique<TestDatagramSocket>(), Config {});
        auto key = InfoHash::get("early-stop-callback-lifetime");
        node.put(key, Value {"local"});
        if (projected)
            node.query(key, std::move(result), std::move(done), Query {Select {}.field(Value::Field::Id)});
        else
            node.get(key, GetCallback {std::move(result)}, std::move(done));

        CPPUNIT_ASSERT_EQUAL(1u, resultCalls);
        CPPUNIT_ASSERT_EQUAL(1u, doneCalls);
        CPPUNIT_ASSERT(success);
        CPPUNIT_ASSERT(resultLifetime.expired());
        CPPUNIT_ASSERT(doneLifetime.expired());
        node.shutdown({}, true);
        CPPUNIT_ASSERT_EQUAL(1u, doneCalls);
    }
}

void
NetworkEngineTester::testGetAndQueryKeepCallbacksUntilBothSearchesFinish()
{
    for (bool projected : {false, true}) {
        unsigned resultCalls = 0, doneCalls = 0;
        bool success = false, releasedBeforeDone = false;
        auto resultCapture = std::make_shared<int>();
        auto doneCapture = std::make_shared<int>();
        std::weak_ptr<int> resultLifetime = resultCapture;
        std::weak_ptr<int> doneLifetime = doneCapture;
        auto result = [&, capture = std::move(resultCapture)](const auto&) {
            ++*capture;
            ++resultCalls;
            return true;
        };
        auto done = [&, capture = std::move(doneCapture)](bool ok, const std::vector<Sp<Node>>&) {
            ++*capture;
            ++doneCalls;
            success = ok;
            releasedBeforeDone = resultLifetime.expired();
        };

        Dht node(std::make_unique<TestDatagramSocket>(true), Config {});
        auto key = InfoHash::get("dual-stack-callback-lifetime");
        if (projected)
            node.query(key, std::move(result), std::move(done), Query {Select {}.field(Value::Field::Id)});
        else
            node.get(key, GetCallback {std::move(result)}, std::move(done));

        // Retain copies of the search wrappers, as other search bookkeeping can.
        auto get4 = node.searches(AF_INET).at(key)->callbacks.begin()->second;
        auto get6 = node.searches(AF_INET6).at(key)->callbacks.begin()->second;
        get4.done_cb(false, {});
        CPPUNIT_ASSERT(!resultLifetime.expired());
        CPPUNIT_ASSERT(!doneLifetime.expired());
        CPPUNIT_ASSERT_EQUAL(0u, doneCalls);

        auto value = std::make_shared<Value>("remote");
        value->id = 42;
        if (projected)
            CPPUNIT_ASSERT(get6.query_cb({std::make_shared<FieldValueIndex>(*value, get6.query->select)}));
        else
            CPPUNIT_ASSERT(get6.get_cb({value}));
        CPPUNIT_ASSERT_EQUAL(1u, resultCalls);
        CPPUNIT_ASSERT_EQUAL(0u, doneCalls);

        get6.done_cb(true, {});
        CPPUNIT_ASSERT_EQUAL(1u, doneCalls);
        CPPUNIT_ASSERT(success);
        CPPUNIT_ASSERT(releasedBeforeDone);
        CPPUNIT_ASSERT(doneLifetime.expired());

        auto lateValue = std::make_shared<Value>("late");
        lateValue->id = 43;
        if (projected)
            CPPUNIT_ASSERT(!get6.query_cb({std::make_shared<FieldValueIndex>(*lateValue, get6.query->select)}));
        else
            CPPUNIT_ASSERT(!get6.get_cb({lateValue}));
        CPPUNIT_ASSERT_EQUAL(1u, resultCalls);
        node.shutdown({}, true);
        CPPUNIT_ASSERT_EQUAL(1u, doneCalls);
    }
}

void
NetworkEngineTester::testPingCompletesOnProtocolError()
{
    auto socket = std::make_unique<TestDatagramSocket>();
    auto& wire = *socket;
    std::vector<bool> results;
    Dht node(std::move(socket), Config {});
    auto peer = makeIPv4("127.0.0.2", 5005);
    node.pingNode(peer, [&](bool ok) { results.push_back(ok); });
    CPPUNIT_ASSERT_EQUAL(size_t {1}, wire.sends.size());
    CPPUNIT_ASSERT(results.empty());

    const auto& ping = wire.sends.front().data;
    ParsedMessage request;
    request.msgpack_unpack(msgpack::unpack(reinterpret_cast<const char*>(ping.data()), ping.size()).get());

    msgpack::sbuffer buffer;
    msgpack::packer<msgpack::sbuffer> pk(&buffer);
    pk.pack_map(4);
    pk.pack(KEY_R);
    pk.pack_map(1);
    pk.pack(KEY_REQ_ID);
    pk.pack(InfoHash::get("ping-peer"));
    pk.pack(KEY_E);
    pk.pack_array(2);
    pk.pack(DhtProtocolException::NOT_FOUND);
    pk.pack("ping unavailable");
    pk.pack(KEY_TID);
    pk.pack(request.tid);
    pk.pack(KEY_Y);
    pk.pack(KEY_E);

    const auto* error = reinterpret_cast<const uint8_t*>(buffer.data());
    node.periodic(error, buffer.size(), peer, clock::now());
    CPPUNIT_ASSERT(results == std::vector<bool> {false});
    CPPUNIT_ASSERT_EQUAL(0u, node.dht(AF_INET).pending_pings);
    node.periodic(error, buffer.size(), peer, clock::now());
    node.stop();
    CPPUNIT_ASSERT(results == std::vector<bool> {false});
}

void
NetworkEngineTester::testPingCompletesOnMalformedReply()
{
    auto socket = std::make_unique<TestDatagramSocket>();
    auto& wire = *socket;
    std::vector<bool> results;
    Dht node(std::move(socket), Config {});
    const auto peer = makeIPv4("127.0.0.2", 5005);
    node.pingNode(peer, [&](bool ok) { results.push_back(ok); });
    CPPUNIT_ASSERT_EQUAL(size_t {1}, wire.sends.size());

    const auto& ping = wire.sends.front().data;
    ParsedMessage request;
    request.msgpack_unpack(msgpack::unpack(reinterpret_cast<const char*>(ping.data()), ping.size()).get());

    msgpack::sbuffer buffer;
    msgpack::packer<msgpack::sbuffer> pk(&buffer);
    pk.pack_map(3);
    pk.pack(KEY_R);
    pk.pack_map(2);
    pk.pack(KEY_REQ_ID);
    pk.pack(InfoHash::get("malformed-pong-peer"));
    pk.pack(KEY_REQ_NODES4);
    pk.pack_bin(1);
    pk.pack_bin_body("x", 1);
    pk.pack(KEY_TID);
    pk.pack(request.tid);
    pk.pack(KEY_Y);
    pk.pack(KEY_R);

    const auto* reply = reinterpret_cast<const uint8_t*>(buffer.data());
    node.periodic(reply, buffer.size(), peer, clock::now());
    CPPUNIT_ASSERT(results == std::vector<bool> {false});
    CPPUNIT_ASSERT_EQUAL(0u, node.dht(AF_INET).pending_pings);
    node.periodic(reply, buffer.size(), peer, clock::now());
    node.stop();
    CPPUNIT_ASSERT(results == std::vector<bool> {false});
}

void
NetworkEngineTester::testDestructionCancelsRequestsSharingANode()
{
    Scheduler scheduler;
    std::mt19937_64 rd(42);
    auto myid = InfoHash::get("shared-ping-node");
    int onNewNodeCalls = 0;
    unsigned expirations = 0;
    auto peer = std::make_shared<Node>(InfoHash {}, makeIPv4("127.0.0.2", 5005), rd);
    auto onExpired = [&](const net::Request&, bool) { ++expirations; };
    {
        auto engine = makeEngine(std::make_unique<TestDatagramSocket>(), scheduler, myid, rd, onNewNodeCalls);
        engine.sendPing(peer, {}, onExpired);
        engine.sendPing(peer, {}, onExpired);
        CPPUNIT_ASSERT_EQUAL(size_t {2}, peer->getPendingMessageCount());
    }
    CPPUNIT_ASSERT_EQUAL(size_t {0}, peer->getPendingMessageCount());
    CPPUNIT_ASSERT_EQUAL(0u, expirations);
}

void
NetworkEngineTester::testShutdownCompletesPendingOperations()
{
    std::vector<bool> results;
    bool stopped = false;
    auto capture = std::make_shared<int>();
    std::weak_ptr<int> lifetime = capture;
    Dht node(std::make_unique<TestDatagramSocket>(true), Config {});
    auto key = InfoHash::get("native-shutdown");
    auto done = [&](bool ok) {
        results.push_back(ok);
    };

    node.get(key, GetCallback {[capture = std::move(capture)](const auto&) { return true; }}, done);
    node.query(key, [](const auto&) { return true; }, done, Query {Select {}.field(Value::Field::Id)});
    node.put(key, Value {"pending"}, done, time_point::max(), true);
    node.pingNode(makeIPv4("127.0.0.2", 5005), done);
    CPPUNIT_ASSERT(results.empty());

    node.shutdown(
        [&] {
            stopped = true;
            CPPUNIT_ASSERT(results == std::vector<bool>(4, false));
            CPPUNIT_ASSERT(lifetime.expired());
        },
        true);
    CPPUNIT_ASSERT(stopped);
    node.shutdown({}, true);
    CPPUNIT_ASSERT(results == std::vector<bool>(4, false));
}

void
NetworkEngineTester::testShutdownWaitsForFinalAnnounces()
{
    auto socket = std::make_unique<TestDatagramSocket>();
    auto peerSocket = std::make_unique<TestDatagramSocket>();
    auto& wire = *socket;
    auto& peerWire = *peerSocket;
    peerWire.bound_.setPort(4223);
    Config config;
    config.maintain_storage = true;
    Dht node(std::move(socket), config);
    Dht peer(std::move(peerSocket), Config {});
    node.insertNode(peer.getNodeId(), peerWire.bound_);

    auto deliver = [](TestDatagramSocket& from, Dht& to) {
        for (const auto& packet : std::exchange(from.sends, {}))
            to.periodic(packet.data.data(), packet.data.size(), from.bound_, clock::now());
    };
    auto exchangePackets = [&] {
        node.periodic(nullptr, 0, {}, clock::now());
        deliver(wire, peer);
        deliver(peerWire, node);
    };

    auto announced = InfoHash::get("already announced");
    auto pending = InfoHash::get("pending announce");
    if (pending < announced)
        std::swap(announced, pending);
    bool putDone = false;
    unsigned shutdownCalls = 0;
    node.put(announced, Value {"first"}, [&](bool ok) { putDone = ok; }, time_point::max(), true);
    for (unsigned i = 0; i < 20 && not putDone; ++i)
        exchangePackets();
    CPPUNIT_ASSERT(putDone);

    node.put(pending, Value {"second"});
    node.shutdown([&] { ++shutdownCalls; });
    // The already-announced value completes synchronously; the new value still needs a reply.
    CPPUNIT_ASSERT_EQUAL(0u, shutdownCalls);
    for (unsigned i = 0; i < 20 && not shutdownCalls; ++i)
        exchangePackets();
    CPPUNIT_ASSERT_EQUAL(1u, shutdownCalls);
    node.stop();
    CPPUNIT_ASSERT_EQUAL(1u, shutdownCalls);
}

void
NetworkEngineTester::testGetRequestReuse()
{
    struct ReuseCase
    {
        const char* name;
        bool projected;
        Query requested;
        Query answered;
        bool shouldSend;
    };
    const Select ids = Select {}.field(Value::Field::Id);
    const Select idTypes = Select {}.field(Value::Field::Id).field(Value::Field::ValueType);
    const std::vector<ReuseCase> cases {
        {"different projection filters",    true,  Query {ids, Where {}.valueType(1)},       Query {ids},                        true },
        {"matching projection filters",
         true,                                     Query {ids, Where {}.valueType(1)},
         Query {ids, Where {}.valueType(1)},
         false                                                                                                                        },
        {"wider matching projection",
         true,                                     Query {ids, Where {}.valueType(1)},
         Query {idTypes, Where {}.valueType(1)},
         false                                                                                                                        },
        {"narrower projection",             true,  Query {idTypes, Where {}.valueType(1)},   Query {ids, Where {}.valueType(1)}, true },
        {"filtered answer is incomplete",   true,  Query {ids},                              Query {ids, Where {}.valueType(1)}, true },
        {"ordinary get can filter locally", false, Query {Select {}, Where {}.valueType(1)}, Query {},                           false},
    };

    for (auto state : {net::Request::State::PENDING, net::Request::State::COMPLETED}) {
        for (const auto& testCase : cases) {
            Config config {};
            config.max_req_per_sec = -1;
            config.max_peer_req_per_sec = -1;
            Dht localDht(std::make_unique<TestDatagramSocket>(), config, {}, std::make_unique<std::mt19937_64>(42));
            const auto now = localDht.scheduler.time();
            auto search = std::make_shared<Dht::Search>();
            search->id = InfoHash::getRandom(localDht.rd);
            search->af = AF_INET;
            auto requested = std::make_shared<Query>(testCase.requested);
            auto answered = std::make_shared<Query>(testCase.answered);
            Dht::Get operation {};
            operation.start = now - std::chrono::seconds {1};
            operation.query = requested;
            if (testCase.projected)
                operation.query_cb = [](const std::vector<Sp<FieldValueIndex>>&) {
                    return true;
                };
            else
                operation.get_cb = [](const std::vector<Sp<Value>>&) {
                    return true;
                };
            operation.done_cb = [](bool, const std::vector<Sp<Node>>&) {
            };
            search->callbacks.emplace(operation.start, operation);
            auto peer = std::make_shared<Node>(InfoHash::getRandom(localDht.rd),
                                               makeIPv4("127.0.0.2", 5005),
                                               localDht.rd,
                                               false);
            auto searchNode = std::make_unique<Dht::SearchNode>(peer);
            searchNode->last_get_reply = now;
            auto reply = std::make_shared<net::Request>(state);
            reply->node = peer;
            reply->reply_time = now;
            searchNode->getStatus[answered] = reply;
            auto searchNodePtr = search->nodes.emplace_back(std::move(searchNode)).get();

            auto sent = localDht.searchSendGetValues(search, searchNodePtr, true);

            CPPUNIT_ASSERT_EQUAL_MESSAGE(testCase.name, testCase.shouldSend, sent != nullptr);
            CPPUNIT_ASSERT_EQUAL_MESSAGE(testCase.name,
                                         testCase.shouldSend,
                                         searchNodePtr->getStatus.count(requested) != 0);
        }
    }
}

void
NetworkEngineTester::testFilteredProjectionDoesNotWaitForUnrelatedPeer()
{
    Config config {};
    config.max_req_per_sec = -1;
    config.max_peer_req_per_sec = -1;
    auto socket = std::make_unique<TestDatagramSocket>();
    auto socketPtr = socket.get();
    auto random = std::make_unique<std::mt19937_64>(43);
    Dht localDht(std::move(socket), config, {}, std::move(random));
    const auto now = localDht.scheduler.time();
    auto search = std::make_shared<Dht::Search>();
    search->id = InfoHash::getRandom(localDht.rd);
    search->af = AF_INET;
    search->refill_time = now;
    search->nextSearchStep = localDht.scheduler.add(time_point::max(), [] {});
    auto broad = std::make_shared<Query>(Select {}.field(Value::Field::Id));
    auto filtered = std::make_shared<Query>(Select {}.field(Value::Field::Id), Where {}.valueType(1));
    Dht::Get broadOperation {};
    broadOperation.start = now - std::chrono::seconds {2};
    broadOperation.query = broad;
    broadOperation.query_cb = [](const std::vector<Sp<FieldValueIndex>>&) {
        return true;
    };
    broadOperation.done_cb = [](bool, const std::vector<Sp<Node>>&) {
    };
    search->callbacks.emplace(broadOperation.start, broadOperation);
    size_t filteredCallbacks = 0;
    Dht::Get filteredOperation {};
    filteredOperation.start = now - std::chrono::seconds {1};
    filteredOperation.query = filtered;
    filteredOperation.query_cb = [&](const std::vector<Sp<FieldValueIndex>>&) {
        ++filteredCallbacks;
        return true;
    };
    filteredOperation.done_cb = [](bool, const std::vector<Sp<Node>>&) {
    };
    search->callbacks.emplace(filteredOperation.start, filteredOperation);
    for (unsigned peerIndex = 0; peerIndex < 2; ++peerIndex) {
        auto peer = std::make_shared<Node>(InfoHash::getRandom(localDht.rd),
                                           makeIPv4(peerIndex == 0 ? "127.0.0.2" : "127.0.0.3", 5005),
                                           localDht.rd,
                                           false);
        auto searchNode = std::make_unique<Dht::SearchNode>(peer);
        searchNode->last_get_reply = now;
        searchNode->token = Blob {1};
        auto state = peerIndex == 0 ? net::Request::State::COMPLETED : net::Request::State::PENDING;
        auto request = std::make_shared<net::Request>(state);
        request->node = peer;
        request->reply_time = now;
        searchNode->getStatus[broad] = request;
        search->nodes.emplace_back(std::move(searchNode));
    }
    auto& readyPeer = *search->nodes.front();
    auto reply = readyPeer.getStatus.at(broad);
    net::RequestAnswer answer {};
    answer.ntoken = Blob {1};
    Value value {(const uint8_t*) "a", 1};
    value.id = 42;
    answer.fields.emplace_back(std::make_shared<FieldValueIndex>(value, broad->select));

    socketPtr->sends.clear();
    localDht.searchNodeGetDone(*reply, std::move(answer), search, broad);
    localDht.searchStep(search);

    CPPUNIT_ASSERT_EQUAL(size_t {0}, filteredCallbacks);
    CPPUNIT_ASSERT(not socketPtr->sends.empty());
    CPPUNIT_ASSERT(readyPeer.getStatus.count(filtered) != 0);

    auto filteredReply = std::make_shared<net::Request>(net::Request::State::COMPLETED);
    filteredReply->node = readyPeer.node;
    filteredReply->reply_time = now;
    readyPeer.getStatus[filtered] = filteredReply;
    net::RequestAnswer filteredAnswer {};
    filteredAnswer.ntoken = Blob {1};
    filteredAnswer.fields.emplace_back(std::make_shared<FieldValueIndex>(value, filtered->select));
    localDht.searchNodeGetDone(*filteredReply, std::move(filteredAnswer), search, filtered);

    CPPUNIT_ASSERT_EQUAL(size_t {1}, filteredCallbacks);
}

void
NetworkEngineTester::testFindNodeRequestReuse()
{
    Config config {};
    config.max_req_per_sec = -1;
    config.max_peer_req_per_sec = -1;
    Dht localDht(std::make_unique<TestDatagramSocket>(), config, {}, std::make_unique<std::mt19937_64>(44));
    const auto now = localDht.scheduler.time();
    auto search = std::make_shared<Dht::Search>();
    search->id = InfoHash::getRandom(localDht.rd);
    search->af = AF_INET;
    auto peer = std::make_shared<Node>(InfoHash::getRandom(localDht.rd),
                                       makeIPv4("127.0.0.2", 5005),
                                       localDht.rd,
                                       false);
    auto searchNode = std::make_unique<Dht::SearchNode>(peer);
    searchNode->last_get_reply = now;
    auto searchNodePtr = search->nodes.emplace_back(std::move(searchNode)).get();

    CPPUNIT_ASSERT(localDht.searchSendGetValues(search) == searchNodePtr);
    CPPUNIT_ASSERT_EQUAL(size_t {1}, searchNodePtr->getStatus.size());
    CPPUNIT_ASSERT(searchNodePtr->getStatus.begin()->second->getType() == MessageType::FindNode);
    CPPUNIT_ASSERT(not localDht.searchSendGetValues(search));

    auto reply = std::make_shared<net::Request>(net::Request::State::COMPLETED);
    reply->reply_time = now;
    searchNodePtr->getStatus.begin()->second = reply;

    CPPUNIT_ASSERT(not localDht.searchSendGetValues(search));
}

} // namespace test

#endif
