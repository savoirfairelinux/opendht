// Copyright (c) 2014-2026 Savoir-faire Linux Inc.
// SPDX-License-Identifier: MIT

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "dhtrunner.h"
#include "securedht.h"
#include "network_utils.h"
#ifdef OPENDHT_PEER_DISCOVERY
#include "peer_discovery.h"
#endif
#ifdef OPENDHT_PROXY_CLIENT
#include "dht_proxy_client.h"
#endif

#include <fstream>
#include <optional>
#include <utility>

namespace dht {

using namespace std::literals;

constexpr auto PEER_DISCOVERY_DHT_SERVICE = "dht"sv;

struct NodeInsertionPack
{
    dht::InfoHash nodeId;
    in_port_t port;
    dht::NetId net;
    MSGPACK_DEFINE(nodeId, port, net)
};

DhtRunner::DhtRunner()
    : dht_()
{
#ifdef _WIN32
    WSADATA wsd;
    if (WSAStartup(MAKEWORD(2, 2), &wsd) != 0)
        throw DhtException("Can't initialize Winsock2");
#endif
}

DhtRunner::~DhtRunner()
{
    join();
#ifdef _WIN32
    WSACleanup();
#endif
}

void
DhtRunner::run(in_port_t port, Config& config, Context&& context)
{
    config.bind4.setFamily(AF_INET);
    config.bind4.setPort(port);
    config.bind6.setFamily(AF_INET6);
    config.bind6.setPort(port);
    run(config, std::move(context));
}

void
DhtRunner::run(const char* ip4, const char* ip6, const char* service, Config& config, Context&& context)
{
    auto res4 = SockAddr::resolve(ip4, service);
    auto res6 = SockAddr::resolve(ip6, service);
    if (res4.empty())
        res4.emplace_back();
    if (res6.empty())
        res6.emplace_back();
    config.bind4 = std::move(res4.front());
    config.bind6 = std::move(res6.front());
    run(config, std::move(context));
}

void
DhtRunner::run(const Config& config, Context&& context)
{
    std::lock_guard lck(dht_mtx);
    if (running != State::Idle) {
        if (context.logger)
            context.logger->w("[runner %p] Node is already running. Call join() first before calling run() again.",
                              fmt::ptr(this));
        return;
    }
    // Publish Running only when initialization can no longer fail. A concurrent
    // submission must never be left queued after a failed run().

    try {
        auto local4 = config.bind4;
        auto local6 = config.bind6;
        if (not local4 and not local6) {
            if (context.logger)
                context.logger
                    ->w("[runner %p] No address to bind specified in the configuration, using default addresses",
                        fmt::ptr(this));
            local4.setFamily(AF_INET);
            local6.setFamily(AF_INET6);
        }
        auto state_path = config.dht_config.node_config.persist_path;
        if (not state_path.empty())
            state_path += "_port.txt";
        // Ports loaded from the persisted state are a best-effort hint to keep a
        // stable identity across restarts; remember which ones we set so that we
        // can fall back to random ports if they are already in use (e.g. a fast
        // restart while the previous instance still holds them).
        bool triedSavedPort = false;
        if (not state_path.empty() && (local4.getPort() == 0 || local6.getPort() == 0)) {
            std::ifstream inConfig(state_path);
            if (inConfig.is_open()) {
                in_port_t port;
                if (inConfig >> port) {
                    if (local4.getPort() == 0) {
                        if (context.logger)
                            context.logger->d("[runner %p] Using IPv4 port %hu from saved configuration",
                                              fmt::ptr(this),
                                              port);
                        local4.setPort(port);
                        triedSavedPort = true;
                    }
                }
                if (inConfig >> port) {
                    if (local6.getPort() == 0) {
                        if (context.logger)
                            context.logger->d("[runner %p] Using IPv6 port %hu from saved configuration",
                                              fmt::ptr(this),
                                              port);
                        local6.setPort(port);
                        triedSavedPort = true;
                    }
                }
            }
        }

        if (context.logger) {
            logger_ = context.logger;
            logger_->d("[runner %p] state changed to Running", fmt::ptr(this));
        }

#ifdef OPENDHT_PROXY_CLIENT
        config_ = config;
        identityAnnouncedCb_ = context.identityAnnouncedCb;
#endif

        if (config.proxy_server.empty()) {
            if (not context.sock) {
                try {
                    context.sock.reset(new net::UdpSocket(local4, local6, context.logger));
                } catch (const DhtException&) {
                    if (not triedSavedPort)
                        throw;
                    // The saved ports are unavailable (typically still held by a
                    // previous instance): fall back to OS-assigned ports.
                    if (context.logger)
                        context.logger->w("[runner %p] Saved ports unavailable, falling back to random ports",
                                          fmt::ptr(this));
                    local4.setPort(0);
                    local6.setPort(0);
                    context.sock.reset(new net::UdpSocket(local4, local6, context.logger));
                }
            }
            context.sock->setOnReceive([&](net::PacketList&& pkts) {
                net::PacketList ret;
                {
                    std::lock_guard lck(sock_mtx);
                    rcv.splice(rcv.end(), std::move(pkts));
                    size_t dropped = 0;
                    while (rcv.size() > net::RX_QUEUE_MAX_SIZE) {
                        rcv.pop_front();
                        dropped++;
                    }
                    if (dropped and logger_) {
                        logger_->w("[runner %p] dropped %zu packets: queue is full!", fmt::ptr(this), dropped);
                    }
                    ret = std::move(rcv_free);
                }
                cv.notify_all();
                return ret;
            });
            if (not state_path.empty()) {
                std::ofstream outConfig(state_path);
                outConfig << context.sock->getBoundRef(AF_INET).getPort() << std::endl;
                outConfig << context.sock->getBoundRef(AF_INET6).getPort() << std::endl;
            }
            auto dht = std::make_unique<Dht>(std::move(context.sock),
                                             SecureDht::getConfig(config.dht_config),
                                             context.logger,
                                             std::move(context.rng));
            dht_ = std::make_unique<SecureDht>(std::move(dht),
                                               config.dht_config,
                                               std::move(context.identityAnnouncedCb),
                                               context.logger);
        } else {
            enableProxy_(true);
        }

        statusCbs.clear();
        if (context.statusChangedCallback)
            statusCbs.emplace_back(std::move(context.statusChangedCallback));
        if (context.certificateStore)
            dht_->setLocalCertificateStore(std::move(context.certificateStore));
        if (context.publicAddressChangedCb)
            dht_->setOnPublicAddressChanged(std::move(context.publicAddressChangedCb));
        if (config.threaded)
            startThread(config, context);
    } catch (...) {
#ifdef OPENDHT_PEER_DISCOVERY
        if (peerDiscovery_)
            peerDiscovery_->stop();
#endif
        peerDiscovery_.reset();
        statusCbs.clear();
        dht_.reset();
        config_ = {};
        identityAnnouncedCb_ = {};
        use_proxy = false;
        throw;
    }
    running = State::Running;
}

void
DhtRunner::startThread(const Config& config, [[maybe_unused]] Context& context)
{
    if (config.proxy_server.empty()) {
        if (config.peer_discovery or config.peer_publish) {
#ifdef OPENDHT_PEER_DISCOVERY
            peerDiscovery_ = context.peerDiscovery ? std::move(context.peerDiscovery)
                                                   : std::make_shared<PeerDiscovery>();
#else
            std::cerr << "Peer discovery requested but OpenDHT built without peer discovery support." << std::endl;
#endif
        }

#ifdef OPENDHT_PEER_DISCOVERY
        auto netId = config.dht_config.node_config.network;
        if (config.peer_discovery) {
            const auto nodeId = dht_->getNodeId();
            peerDiscovery_->startDiscovery<NodeInsertionPack>(
                PEER_DISCOVERY_DHT_SERVICE, [this, netId, nodeId](NodeInsertionPack&& v, SockAddr&& addr) {
                    addr.setPort(v.port);
                    if (v.nodeId != nodeId && netId == v.net)
                        bootstrap(v.nodeId, addr);
                });
        }
        if (config.peer_publish) {
            msgpack::sbuffer sbuf_node;
            NodeInsertionPack adc;
            adc.net = netId;
            adc.nodeId = dht_->getNodeId();
            if (auto socket = dht_->getSocket()) {
                // IPv4
                if (const auto& bound4 = socket->getBoundRef(AF_INET)) {
                    adc.port = bound4.getPort();
                    msgpack::pack(sbuf_node, adc);
                    peerDiscovery_->startPublish(AF_INET, PEER_DISCOVERY_DHT_SERVICE, sbuf_node);
                }
                // IPv6
                if (const auto& bound6 = socket->getBoundRef(AF_INET6)) {
                    adc.port = bound6.getPort();
                    sbuf_node.clear();
                    msgpack::pack(sbuf_node, adc);
                    peerDiscovery_->startPublish(AF_INET6, PEER_DISCOVERY_DHT_SERVICE, sbuf_node);
                }
            }
        }
        if (peerDiscovery_) {
            statusCbs.emplace_back([this](NodeStatus status4, NodeStatus status6) {
                if (status4 == NodeStatus::Disconnected && status6 == NodeStatus::Disconnected) {
                    peerDiscovery_->connectivityChanged();
                } else if (status4 != NodeStatus::Connected || status6 != NodeStatus::Connected) {
                    peerDiscovery_->stopConnectivityChanged();
                }
            });
        }
#endif
    }

    dht_thread = std::thread([this]() {
        for (;;) {
            std::unique_lock lk(dht_mtx);
            if (not isRunning())
                return;
            time_point wakeup = loop_();

            auto hasJobToDo = [this]() {
                if (not isRunning())
                    return true;
                {
                    std::lock_guard lck(sock_mtx);
                    if (not rcv.empty())
                        return true;
                }
                {
                    std::lock_guard lck(storage_mtx);
                    if (not pending_ops_prio.empty())
                        return true;
                    auto s = getStatus();
                    if (not pending_ops.empty()
                        and (s == NodeStatus::Connected or s == NodeStatus::Disconnected or running == State::Stopping))
                        return true;
                }
                return false;
            };
            if (wakeup == time_point::max())
                cv.wait(lk, hasJobToDo);
            else
                cv.wait_until(lk, wakeup, hasJobToDo);
        }
    });
}

void
DhtRunner::shutdown(ShutdownCallback cb, bool stop)
{
    std::unique_lock lck(storage_mtx);
    auto expected = State::Running;
    if (not running.compare_exchange_strong(expected, State::Stopping)) {
        if (expected == State::Stopping and ongoing_ops) {
            if (cb)
                shutdownCallbacks_.emplace_back(std::move(cb));
        } else if (cb) {
            lck.unlock();
            cb();
        }
        return;
    }
    shutdownCallbacks_.emplace_back(std::move(cb));
    pending_ops.emplace([this, stop](SecureDht& dht) { dht.shutdown([this] { opEnded(); }, stop); });
    ongoing_ops++;
    cv.notify_all();
}

void
DhtRunner::opEnded()
{
    // join() resets accounting before reporting abandonment to callers.
    if (running == State::Joining)
        return;
    if (--ongoing_ops == 0)
        checkShutdown();
}

void
DhtRunner::queueOperation(DoneCallback cb, std::function<void(SecureDht&, const DoneCallback&)> start, bool priority)
{
    std::unique_lock lock(storage_mtx);
    if (running != State::Running) {
        lock.unlock();
        start = {};
        if (cb)
            cb(false, {});
        return;
    }

    // Share the completion with the queue until dispatch. After dispatch the
    // backend owns it.
    auto callback = std::make_shared<std::optional<DoneCallback>>(std::in_place);
    callback->value().swap(cb);
    DoneCallback done = [this, callback](bool ok, const std::vector<Sp<Node>>& nodes) {
        if (not *callback)
            return;
        {
            DoneCallback user;
            user.swap(**callback);
            callback->reset();
            if (user)
                user(ok, nodes);
        }
        opEnded();
    };
    auto& queue = priority ? pending_ops_prio : pending_ops;
    queue.emplace([start = std::move(start), done](SecureDht& dht) { start(dht, done); }, done);
    ongoing_ops++;
    cv.notify_all();
}

void
DhtRunner::queuePriority(std::function<void(SecureDht&)> work)
{
    std::lock_guard lock(storage_mtx);
    if (running == State::Joining)
        return;
    pending_ops_prio.emplace(std::move(work));
    cv.notify_all();
}

bool
DhtRunner::checkShutdown()
{
    decltype(shutdownCallbacks_) cbs;
    {
        std::lock_guard lck(storage_mtx);
        if (running != State::Stopping or ongoing_ops)
            return false;
        cbs = std::move(shutdownCallbacks_);
    }
    for (auto& cb : cbs)
        if (cb)
            cb();
    return true;
}

void
DhtRunner::join()
{
    decltype(pending_ops) ops, priorityOps;
    decltype(shutdownCallbacks_) shutdownCallbacks;
    {
        std::unique_lock lck(dht_mtx);
        if (running == State::Joining) {
            cv.wait(lck, [this] { return running != State::Joining; });
            return;
        }
        if (running == State::Idle && not dht_)
            return;
        running = State::Joining;
        cv.notify_all();
#ifdef OPENDHT_PEER_DISCOVERY
        if (peerDiscovery_)
            peerDiscovery_->stop();
#endif
        if (dht_)
            if (auto sock = dht_->getSocket())
                sock->stop();
        if (logger_)
            logger_->debug("[runner {:p}] joining", fmt::ptr(this));
    }

    if (dht_thread.joinable())
        dht_thread.join();

    {
        std::lock_guard lck(storage_mtx);
        if (ongoing_ops and logger_) {
            logger_->warn("[runner {:p}] stopping with {:d} remaining ops", fmt::ptr(this), ongoing_ops.load());
        }
        pending_ops.swap(ops);
        pending_ops_prio.swap(priorityOps);
        ongoing_ops = 0;
        shutdownCallbacks_.swap(shutdownCallbacks);
    }
    std::unique_ptr<SecureDht> dht;
    {
        std::lock_guard lck(dht_mtx);
        peerDiscovery_.reset();
        dht = std::move(dht_);
        statusCbs.clear();
        status4 = NodeStatus::Disconnected;
        status6 = NodeStatus::Disconnected;
    }
    if (dht)
        dht->stop();
    dht.reset();
    for (auto* queue : {&ops, &priorityOps}) {
        while (not queue->empty()) {
            DoneCallback abandon = std::move(queue->front().abandon);
            queue->pop();
            if (abandon)
                abandon(false, {});
        }
    }
    shutdownCallbacks.clear();
    {
        std::lock_guard lck(sock_mtx);
        rcv.clear();
        rcv_free.clear();
    }
    {
        std::lock_guard lck(dht_mtx);
        running = State::Idle;
        cv.notify_all();
    }
}

SockAddr
DhtRunner::getBound(sa_family_t af) const
{
    std::lock_guard lck(dht_mtx);
    if (dht_)
        if (auto sock = dht_->getSocket())
            return sock->getBound(af);
    return SockAddr {};
}

in_port_t
DhtRunner::getBoundPort(sa_family_t af) const
{
    std::lock_guard lck(dht_mtx);
    if (dht_)
        if (auto sock = dht_->getSocket())
            return sock->getPort(af);
    return 0;
}

void
DhtRunner::dumpTables() const
{
    std::lock_guard lck(dht_mtx);
    if (dht_)
        dht_->dumpTables();
}

InfoHash
DhtRunner::getId() const
{
    return dht_ ? dht_->getId() : InfoHash {};
}

std::shared_ptr<crypto::PublicKey>
DhtRunner::getPublicKey() const
{
    return dht_ ? dht_->getPublicKey() : std::shared_ptr<crypto::PublicKey> {};
}

InfoHash
DhtRunner::getNodeId() const
{
    return dht_ ? dht_->getNodeId() : InfoHash {};
}

std::pair<size_t, size_t>
DhtRunner::getStoreSize() const
{
    std::lock_guard lck(dht_mtx);
    if (!dht_)
        return {};
    return dht_->getStoreSize();
}

void
DhtRunner::setStorageLimit(size_t limit)
{
    std::lock_guard lck(dht_mtx);
    if (!dht_)
        throw std::runtime_error("dht is not running");
    return dht_->setStorageLimit(limit);
}

size_t
DhtRunner::getStorageLimit() const
{
    std::lock_guard lck(dht_mtx);
    if (!dht_)
        throw std::runtime_error("dht is not running");
    return dht_->getStorageLimit();
}

void
DhtRunner::setLocalStorageLimit(size_t limit)
{
    std::lock_guard lck(dht_mtx);
    if (!dht_)
        throw std::runtime_error("dht is not running");
    return dht_->setLocalStorageLimit(limit);
}

size_t
DhtRunner::getLocalStorageLimit() const
{
    std::lock_guard lck(dht_mtx);
    if (!dht_)
        throw std::runtime_error("dht is not running");
    return dht_->getLocalStorageLimit();
}

std::vector<NodeExport>
DhtRunner::exportNodes() const
{
    std::lock_guard lck(dht_mtx);
    if (!dht_)
        return {};
    return dht_->exportNodes();
}

std::vector<ValuesExport>
DhtRunner::exportValues() const
{
    std::lock_guard lck(dht_mtx);
    if (!dht_)
        return {};
    return dht_->exportValues();
}

void
DhtRunner::setLogger(const Sp<Logger>& logger)
{
    std::lock_guard lck(dht_mtx);
    logger_ = logger;
    if (dht_)
        dht_->setLogger(logger);
}

void
DhtRunner::setLogFilter(const InfoHash& f)
{
    std::lock_guard lck(dht_mtx);
    if (dht_)
        dht_->setLogFilter(f);
}

void
DhtRunner::registerType(const ValueType& type)
{
    std::lock_guard lck(dht_mtx);
    if (not dht_)
        throw std::runtime_error("DHT runner is not running");
    dht_->registerType(type);
}

void
DhtRunner::registerInsecureType(const ValueType& type)
{
    std::lock_guard lck(dht_mtx);
    dht_->registerInsecureType(type);
}

void
DhtRunner::importValues(const std::vector<ValuesExport>& values)
{
    std::lock_guard lock(dht_mtx);
    if (not dht_ || running == State::Joining)
        return;
    dht_->importValues(values);
    // Recompute the runner wakeup after import schedules value expirations.
    queuePriority([](SecureDht&) {});
}

unsigned
DhtRunner::getNodesStats(sa_family_t af,
                         unsigned* good_return,
                         unsigned* dubious_return,
                         unsigned* cached_return,
                         unsigned* incoming_return) const
{
    const auto stats = getNodesStats(af);
    if (good_return)
        *good_return = stats.good_nodes;
    if (dubious_return)
        *dubious_return = stats.dubious_nodes;
    if (cached_return)
        *cached_return = stats.cached_nodes;
    if (incoming_return)
        *incoming_return = stats.incoming_nodes;
    return stats.good_nodes + stats.dubious_nodes;
}

NodeStats
DhtRunner::getNodesStats(sa_family_t af) const
{
    std::lock_guard lck(dht_mtx);
    return dht_ ? dht_->getNodesStats(af) : NodeStats {};
}

NodeInfo
DhtRunner::getNodeInfo() const
{
    NodeInfo info {};
    std::lock_guard lck(dht_mtx);
    if (dht_)
        info = dht_->getNodeInfo();
    info.ongoing_ops = ongoing_ops;
    return info;
}

void
DhtRunner::getNodeInfo(std::function<void(std::shared_ptr<NodeInfo>)> cb)
{
    if (not cb)
        return;
    std::unique_lock lock(storage_mtx);
    if (running == State::Joining) {
        lock.unlock();
        cb(std::make_shared<NodeInfo>());
        return;
    }
    pending_ops_prio.emplace([cb = std::move(cb), this](SecureDht& dht) {
        auto sinfo = std::make_shared<NodeInfo>();
        *sinfo = dht.getNodeInfo();
        sinfo->ongoing_ops = ongoing_ops;
        cb(std::move(sinfo));
        opEnded();
    });
    ongoing_ops++;
    cv.notify_all();
}

std::vector<unsigned>
DhtRunner::getNodeMessageStats(bool in) const
{
    std::lock_guard lck(dht_mtx);
    return dht_ ? dht_->getNodeMessageStats(in) : std::vector<unsigned> {};
}

std::string
DhtRunner::getStorageLog() const
{
    std::lock_guard lck(dht_mtx);
    return dht_ ? dht_->getStorageLog() : std::string {};
}
std::string
DhtRunner::getStorageLog(const InfoHash& f) const
{
    std::lock_guard lck(dht_mtx);
    return dht_ ? dht_->getStorageLog(f) : std::string {};
}
std::string
DhtRunner::getRoutingTablesLog(sa_family_t af) const
{
    std::lock_guard lck(dht_mtx);
    return dht_ ? dht_->getRoutingTablesLog(af) : std::string {};
}
std::string
DhtRunner::getSearchesLog(sa_family_t af) const
{
    std::lock_guard lck(dht_mtx);
    return dht_ ? dht_->getSearchesLog(af) : std::string {};
}
std::string
DhtRunner::getSearchLog(const InfoHash& f, sa_family_t af) const
{
    std::lock_guard lck(dht_mtx);
    return dht_ ? dht_->getSearchLog(f, af) : std::string {};
}
std::vector<SockAddr>
DhtRunner::getPublicAddress(sa_family_t af) const
{
    std::lock_guard lck(dht_mtx);
    if (dht_)
        return dht_->getPublicAddress(af);
    return {};
}
std::vector<std::string>
DhtRunner::getPublicAddressStr(sa_family_t af) const
{
    auto addrs = getPublicAddress(af);
    std::vector<std::string> ret(addrs.size());
    std::transform(addrs.begin(), addrs.end(), ret.begin(), [](const SockAddr& a) { return a.toString(); });
    return ret;
}

void
DhtRunner::getPublicAddress(std::function<void(std::vector<SockAddr>&&)> cb, sa_family_t af)
{
    if (not cb)
        return;
    std::unique_lock lock(storage_mtx);
    if (running == State::Joining) {
        lock.unlock();
        cb({});
        return;
    }
    pending_ops_prio.emplace([cb = std::move(cb), this, af](SecureDht& dht) {
        cb(dht.getPublicAddress(af));
        opEnded();
    });
    ongoing_ops++;
    cv.notify_all();
}

void
DhtRunner::registerCertificate(const std::shared_ptr<crypto::Certificate>& cert)
{
    std::lock_guard lck(dht_mtx);
    dht_->registerCertificate(cert);
}

void
DhtRunner::setLocalCertificateStore(CertificateStoreQuery&& query_method)
{
    std::lock_guard lck(dht_mtx);
    if (dht_)
        dht_->setLocalCertificateStore(std::forward<CertificateStoreQuery>(query_method));
}

time_point
DhtRunner::loop_()
{
    if (not dht_ || running == State::Joining)
        return {};

    decltype(pending_ops) ops {};
    {
        std::lock_guard lck(storage_mtx);
        auto s = getStatus();
        ops = (pending_ops_prio.empty()
               && (s == NodeStatus::Connected or s == NodeStatus::Disconnected or running == State::Stopping))
                  ? std::move(pending_ops)
                  : std::move(pending_ops_prio);
    }
    while (not ops.empty()) {
        ops.front().start(*dht_);
        ops.pop();
    }

    time_point wakeup {};
    decltype(rcv) received {};
    decltype(rcv) received_treated {};
    {
        std::lock_guard lck(sock_mtx);
        // move to stack
        received = std::move(rcv);
    }

    // Discard old packets
    size_t dropped {0};
    if (not received.empty()) {
        auto limit = clock::now() - net::RX_QUEUE_MAX_DELAY;
        auto it = received.begin();
        while (it != received.end() and it->received < limit) {
            it->data.clear();
            ++it;
            dropped++;
        }
        received_treated.splice(received_treated.end(), received, received.begin(), it);
    }

    // Handle packets
    if (not received.empty()) {
        for (auto& pkt : received) {
            auto now = clock::now();
            if (now - pkt.received > net::RX_QUEUE_MAX_DELAY)
                dropped++;
            else
                wakeup = dht_->periodic(pkt.data.data(), pkt.data.size(), std::move(pkt.from), now);
            pkt.data.clear();
        }
        received_treated.splice(received_treated.end(), std::move(received));
    } else {
        // Or just run the scheduler
        wakeup = dht_->periodic(nullptr, 0, nullptr, 0, clock::now());
    }

    if (not received_treated.empty()) {
        std::lock_guard lck(sock_mtx);
        if (rcv_free.size() < net::RX_QUEUE_MAX_SIZE)
            rcv_free.splice(rcv_free.end(), std::move(received_treated));
    }

    if (dropped && logger_)
        logger_->e("[runner %p] Dropped %zu packets with high delay.", fmt::ptr(this), dropped);

    NodeStatus nstatus4 = dht_->updateStatus(AF_INET);
    NodeStatus nstatus6 = dht_->updateStatus(AF_INET6);
    if (nstatus4 != status4 || nstatus6 != status6) {
        status4 = nstatus4;
        status6 = nstatus6;
        for (auto& cb : statusCbs) {
            cb(status4, status6);
        }
    }

    return wakeup;
}

void
DhtRunner::get(InfoHash hash, GetCallback vcb, DoneCallback dcb, Value::Filter f, Where w)
{
    queueOperation(std::move(dcb),
                   [hash, vcb = std::move(vcb), f = std::move(f), w = std::move(w)](SecureDht& dht,
                                                                                    const DoneCallback& done) mutable {
                       dht.get(hash, std::move(vcb), done, std::move(f), std::move(w));
                   });
}

void
DhtRunner::get(const std::string& key, GetCallback vcb, DoneCallbackSimple dcb, Value::Filter f, Where w)
{
    get(InfoHash::get(key), std::move(vcb), std::move(dcb), std::move(f), std::move(w));
}
void
DhtRunner::query(const InfoHash& hash, QueryCallback cb, DoneCallback done_cb, Query q)
{
    queueOperation(std::move(done_cb),
                   [hash, cb = std::move(cb), q = std::move(q)](SecureDht& dht, const DoneCallback& done) mutable {
                       dht.query(hash, std::move(cb), done, std::move(q));
                   });
}

std::future<size_t>
DhtRunner::listen(InfoHash hash, ValueCallback vcb, Value::Filter f, Where w)
{
    auto ret_token = std::make_shared<std::promise<size_t>>();
    std::unique_lock lck(storage_mtx);
    if (running != State::Running) {
        lck.unlock();
        ret_token->set_value(0);
        return ret_token->get_future();
    }
    pending_ops.emplace(
        [=](SecureDht& dht) mutable {
            size_t token = 0;
            try {
                token = dht.listen(hash, std::move(vcb), std::move(f), std::move(w));
            } catch (const std::exception& e) {
                if (logger_)
                    logger_->error("DHT listen failed: {}", e.what());
            } catch (...) {
                if (logger_)
                    logger_->error("DHT listen failed");
            }
            ret_token->set_value(token);
        },
        [ret_token](bool, const std::vector<Sp<Node>>&) { ret_token->set_value(0); });
    cv.notify_all();
    return ret_token->get_future();
}

std::future<size_t>
DhtRunner::listen(const std::string& key, GetCallback vcb, Value::Filter f, Where w)
{
    return listen(InfoHash::get(key), std::move(vcb), std::move(f), std::move(w));
}

void
DhtRunner::cancelListen(InfoHash h, size_t token)
{
    std::lock_guard lck(storage_mtx);
    if (running != State::Running)
        return;
    ongoing_ops++;
    pending_ops.emplace([=](SecureDht& dht) {
        dht.cancelListen(h, token);
        opEnded();
    });
    cv.notify_all();
}

void
DhtRunner::cancelListen(InfoHash h, std::shared_future<size_t> ftoken)
{
    std::lock_guard lck(storage_mtx);
    if (running != State::Running)
        return;
    ongoing_ops++;
    pending_ops.emplace([this, h, ftoken = std::move(ftoken)](SecureDht& dht) {
        dht.cancelListen(h, ftoken.get());
        opEnded();
    });
    cv.notify_all();
}

void
DhtRunner::put(InfoHash hash, Value&& value, DoneCallback cb, time_point created, bool permanent)
{
    put(hash, std::make_shared<Value>(std::move(value)), std::move(cb), created, permanent);
}

void
DhtRunner::put(InfoHash hash, std::shared_ptr<Value> value, DoneCallback cb, time_point created, bool permanent)
{
    queueOperation(std::move(cb),
                   [hash, value = std::move(value), created, permanent](SecureDht& dht, const DoneCallback& done) {
                       dht.put(hash, value, done, created, permanent);
                   });
}

void
DhtRunner::put(const std::string& key, Value&& value, DoneCallbackSimple cb, time_point created, bool permanent)
{
    put(InfoHash::get(key), std::forward<Value>(value), std::move(cb), created, permanent);
}

void
DhtRunner::cancelPut(const InfoHash& h, Value::Id id)
{
    std::lock_guard lck(storage_mtx);
    if (running == State::Joining)
        return;
    pending_ops.emplace([=](SecureDht& dht) { dht.cancelPut(h, id); });
    cv.notify_all();
}

void
DhtRunner::cancelPut(const InfoHash& h, const std::shared_ptr<Value>& value)
{
    std::lock_guard lck(storage_mtx);
    if (running == State::Joining)
        return;
    pending_ops.emplace([=](SecureDht& dht) { dht.cancelPut(h, value->id); });
    cv.notify_all();
}

void
DhtRunner::putSigned(InfoHash hash, std::shared_ptr<Value> value, DoneCallback cb, bool permanent)
{
    queueOperation(std::move(cb), [hash, value = std::move(value), permanent](SecureDht& dht, const DoneCallback& done) {
        dht.putSigned(hash, value, done, permanent);
    });
}

void
DhtRunner::putSigned(InfoHash hash, Value&& value, DoneCallback cb, bool permanent)
{
    putSigned(hash, std::make_shared<Value>(std::move(value)), std::move(cb), permanent);
}

void
DhtRunner::putSigned(const std::string& key, Value&& value, DoneCallbackSimple cb, bool permanent)
{
    putSigned(InfoHash::get(key), std::forward<Value>(value), std::move(cb), permanent);
}

void
DhtRunner::putEncrypted(InfoHash hash, const PkId& to, std::shared_ptr<Value> value, DoneCallback cb, bool permanent)
{
    queueOperation(std::move(cb),
                   [hash, to, value = std::move(value), permanent](SecureDht& dht, const DoneCallback& done) {
                       dht.putEncrypted(hash, to, value, done, permanent);
                   });
}

void
DhtRunner::putEncrypted(InfoHash hash,
                        const std::shared_ptr<crypto::PublicKey>& to,
                        std::shared_ptr<Value> value,
                        DoneCallback cb,
                        bool permanent)
{
    if (!to) {
        if (cb)
            cb(false, {});
        return;
    }
    queueOperation(std::move(cb),
                   [hash, to, value = std::move(value), permanent](SecureDht& dht, const DoneCallback& done) {
                       dht.putEncrypted(hash, *to, value, done, permanent);
                   });
}

void
DhtRunner::putEncrypted(
    InfoHash hash, const std::shared_ptr<crypto::PublicKey>& to, Value&& value, DoneCallback cb, bool permanent)
{
    putEncrypted(hash, to, std::make_shared<Value>(std::move(value)), std::move(cb), permanent);
}

void
DhtRunner::bootstrap(const std::string& host, const std::string& service)
{
    queuePriority([host, service](SecureDht& dht) { dht.addBootstrap(host, service); });
}

void
DhtRunner::bootstrap(const std::string& hostService)
{
    auto [h, s] = splitPort(hostService);
    queuePriority(
        [host = std::string(h), service = std::string(s)](SecureDht& dht) { dht.addBootstrap(host, service); });
}

void
DhtRunner::clearBootstrap()
{
    queuePriority([](SecureDht& dht) { dht.clearBootstrap(); });
}

void
DhtRunner::bootstrap(std::vector<SockAddr> nodes, DoneCallbackSimple cb)
{
    if (nodes.empty()) {
        if (cb)
            cb(false);
        return;
    }
    queueOperation(
        bindDoneCb(std::move(cb)),
        [nodes = std::move(nodes)](SecureDht& dht, const DoneCallback& done) mutable {
            auto result = std::make_shared<std::pair<size_t, bool>>(nodes.size(), false);
            for (auto& node : nodes) {
                if (node.getPort() == 0)
                    node.setPort(net::DHT_DEFAULT_PORT);
                dht.pingNode(std::move(node), [result, done](bool ok) {
                    result->second |= ok;
                    if (--result->first == 0)
                        done(result->second, {});
                });
            }
        },
        true);
}

void
DhtRunner::bootstrap(SockAddr addr, DoneCallbackSimple cb)
{
    queueOperation(
        bindDoneCb(std::move(cb)),
        [addr = std::move(addr)](SecureDht& dht, const DoneCallback& done) mutable {
            dht.pingNode(std::move(addr), [done](bool ok) { done(ok, {}); });
        },
        true);
}

void
DhtRunner::bootstrap(const InfoHash& id, const SockAddr& address)
{
    std::lock_guard lck(storage_mtx);
    if (running != State::Running)
        return;
    pending_ops_prio.emplace([id, address](SecureDht& dht) mutable { dht.insertNode(id, address); });
    cv.notify_all();
}

void
DhtRunner::bootstrap(std::vector<NodeExport> nodes)
{
    std::lock_guard lck(storage_mtx);
    if (running != State::Running)
        return;
    pending_ops_prio.emplace([nodes = std::move(nodes)](SecureDht& dht) {
        for (auto& node : nodes)
            dht.insertNode(node);
    });
    cv.notify_all();
}

void
DhtRunner::connectivityChanged()
{
    queuePriority([=](SecureDht& dht) {
        dht.connectivityChanged();
#ifdef OPENDHT_PEER_DISCOVERY
        if (peerDiscovery_)
            peerDiscovery_->connectivityChanged();
#endif
    });
}

void
DhtRunner::findCertificate(PkId hash, std::function<void(const std::shared_ptr<crypto::Certificate>&)> cb)
{
    std::unique_lock lck(storage_mtx);
    if (running != State::Running) {
        lck.unlock();
        return;
    }
    ongoing_ops++;
    pending_ops.emplace([this, hash, cb = std::move(cb)](SecureDht& dht) {
        dht.findCertificate(hash, [this, cb = std::move(cb)](const Sp<crypto::Certificate>& crt) {
            cb(crt);
            opEnded();
        });
    });
    cv.notify_all();
}

void
DhtRunner::setProxyServer(const std::string& proxy, const std::string& pushNodeId)
{
#ifdef OPENDHT_PROXY_CLIENT
    std::lock_guard lck(dht_mtx);
    if (running == State::Joining || (config_.proxy_server == proxy && config_.push_node_id == pushNodeId))
        return;
    config_.proxy_server = proxy;
    config_.push_node_id = pushNodeId;
    enableProxy_(use_proxy and not config_.proxy_server.empty());
#else
    if (not proxy.empty())
        throw std::runtime_error("DHT proxy requested but OpenDHT built without proxy support.");
    (void) pushNodeId;
#endif
}

void
DhtRunner::enableProxy(bool proxify)
{
    std::lock_guard lck(dht_mtx);
    enableProxy_(proxify);
}

void
DhtRunner::enableProxy_(bool proxify)
{
#ifdef OPENDHT_PROXY_CLIENT
    if (running == State::Joining)
        return;
    if (proxify) {
        // Init the proxy client
        auto dht_via_proxy = std::make_unique<DhtProxyClient>(
            config_.server_ca,
            config_.client_identity,
            [this] {
                if (config_.threaded)
                    queuePriority([](SecureDht&) {});
            },
            config_.proxy_server,
            config_.proxy_user_agent,
            config_.push_node_id,
            config_.push_token,
            config_.push_topic,
            config_.push_platform,
            logger_);
        auto replacement = std::make_unique<SecureDht>(std::move(dht_via_proxy),
                                                       config_.dht_config,
                                                       identityAnnouncedCb_,
                                                       logger_);
        if (dht_)
            dht_->shutdown({}, true);
        dht_ = std::move(replacement);
    } else if (dht_) {
        dht_->shutdown({}, not dht_->getSocket());
    }
    use_proxy = proxify;
#else
    if (proxify)
        throw std::runtime_error("DHT proxy requested but OpenDHT built without proxy support.");
#endif
}

void
DhtRunner::forwardAllMessages(bool forward)
{
    std::lock_guard lck(dht_mtx);
    if (dht_)
        dht_->forwardAllMessages(forward);
}

/**
 * Updates the push notification device token
 */
void
DhtRunner::setPushNotificationToken(const std::string& token)
{
    std::lock_guard lck(dht_mtx);
#if defined(OPENDHT_PROXY_CLIENT) && defined(OPENDHT_PUSH_NOTIFICATIONS)
    config_.push_token = token;
    if (dht_)
        dht_->setPushNotificationToken(token);
#else
    (void) token;
#endif
}

void
DhtRunner::setPushNotificationTopic(const std::string& topic)
{
    std::lock_guard lck(dht_mtx);
#if defined(OPENDHT_PROXY_CLIENT) && defined(OPENDHT_PUSH_NOTIFICATIONS)
    config_.push_topic = topic;
    if (dht_)
        dht_->setPushNotificationTopic(topic);
#else
    (void) topic;
#endif
}

void
DhtRunner::setPushNotificationPlatform(const std::string& platform)
{
    std::lock_guard lck(dht_mtx);
#if defined(OPENDHT_PROXY_CLIENT) && defined(OPENDHT_PUSH_NOTIFICATIONS)
    config_.push_platform = platform;
    if (dht_)
        dht_->setPushNotificationPlatform(platform);
#else
    (void) platform;
#endif
}

std::future<PushNotificationResult>
DhtRunner::pushNotificationReceived([[maybe_unused]] const std::map<std::string, std::string>& data)
{
#if defined(OPENDHT_PROXY_CLIENT) && defined(OPENDHT_PUSH_NOTIFICATIONS)
    auto ret_token = std::make_shared<std::promise<PushNotificationResult>>();
    auto future = ret_token->get_future();
    std::lock_guard lck(storage_mtx);
    if (running == State::Idle || running == State::Joining) {
        ret_token->set_value(PushNotificationResult::IgnoredStopped);
        return future;
    }
    pending_ops_prio.emplace([ret_token, this, data](SecureDht&) {
        if (dht_)
            ret_token->set_value(dht_->pushNotificationReceived(data));
        else
            ret_token->set_value(PushNotificationResult::IgnoredStopped);
    });
    cv.notify_all();
    return future;
#else
    std::promise<PushNotificationResult> p {};
    p.set_value(PushNotificationResult::IgnoredDisabled);
    return p.get_future();
#endif
}

} // namespace dht
