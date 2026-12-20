// Copyright (c) 2014-2026 Savoir-faire Linux Inc.
// SPDX-License-Identifier: MIT

#include "test_dhtproxy_client.h"

#include <any>
#include <mutex>

#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wkeyword-macro"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wpedantic"
#endif
#define private public
#include "opendht/http.h"
#include "opendht/dht_proxy_client.h"
#undef private
#if defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

#include "../src/op_cache.cpp"
#include "../src/dht_proxy_client.cpp"

namespace test {
CPPUNIT_TEST_SUITE_REGISTRATION(DhtProxyClientTester);

using namespace dht;

void
DhtProxyClientTester::testResubscribeUsesKeyRoute()
{
#ifdef OPENDHT_PUSH_NOTIFICATIONS
    DhtProxyClient client({}, {}, [] {}, "http://127.0.0.1:8080", "OpenDHT-Test", "client-id", "push-token");

    DhtProxyClient::Listener listener {ValueCallback([](const std::vector<Sp<Value>>&, bool) { return true; })};
    listener.opstate = std::make_shared<DhtProxyClient::OperationState>();
    listener.cb = [](const std::vector<Sp<Value>>&, bool, system_clock::time_point) {
        return true;
    };

    auto key = InfoHash::get("proxy-client-resubscribe");
    client.resubscribe(key, 1, listener);

    CPPUNIT_ASSERT(listener.request);
    CPPUNIT_ASSERT_EQUAL(std::string("/key/") + key.toString(), std::string(listener.request->header_.request_target()));
    CPPUNIT_ASSERT(listener.request->body_.find("\"refresh\"") != std::string::npos);
    CPPUNIT_ASSERT(listener.request->body_.find("true") != std::string::npos);
#else
    CPPUNIT_ASSERT(true);
#endif
}

void
DhtProxyClientTester::testSetPushNotificationTokenResubscribesWithNewToken()
{
#ifdef OPENDHT_PUSH_NOTIFICATIONS
    DhtProxyClient client({}, {}, [] {}, "http://127.0.0.1:8080", "OpenDHT-Test", "client-id", "old-token");

    client.statusIpv4_ = NodeStatus::Connected;

    auto key = InfoHash::get("proxy-client-token-rotation");
    auto& search = client.searches_[key];
    auto [it, inserted] = search.listeners.emplace(std::piecewise_construct,
                                                   std::forward_as_tuple(1),
                                                   std::forward_as_tuple(ValueCallback(
                                                       [](const std::vector<Sp<Value>>&, bool) { return true; })));
    CPPUNIT_ASSERT(inserted);

    auto& listener = it->second;
    listener.opstate = std::make_shared<DhtProxyClient::OperationState>();
    listener.cb = [](const std::vector<Sp<Value>>&, bool, system_clock::time_point) {
        return true;
    };

    client.setPushNotificationToken("new-token");

    CPPUNIT_ASSERT(listener.request);
    CPPUNIT_ASSERT_EQUAL(std::string("/key/") + key.toString(), std::string(listener.request->header_.request_target()));
    CPPUNIT_ASSERT(listener.request->body_.find("new-token") != std::string::npos);
    CPPUNIT_ASSERT(listener.request->body_.find("old-token") == std::string::npos);
    CPPUNIT_ASSERT(listener.request->body_.find("\"refresh\"") != std::string::npos);
    CPPUNIT_ASSERT(listener.request->body_.find("true") != std::string::npos);
#else
    CPPUNIT_ASSERT(true);
#endif
}

void
DhtProxyClientTester::testShutdownCompletesPendingRequests()
{
    asio::io_context io;
    asio::ip::tcp::acceptor server(io, {asio::ip::address_v4::loopback(), 0});
    auto url = "http://127.0.0.1:" + std::to_string(server.local_endpoint().port());
    for (bool stop : {false, true}) {
        std::vector<bool> results;
        bool stopped = false;
        auto capture = std::make_shared<int>();
        std::weak_ptr<int> lifetime = capture;
        DhtProxyClient client({}, {}, [] {}, url, "OpenDHT-Test");
        auto key = InfoHash::get("proxy-shutdown");
        auto done = [&](bool ok) {
            results.push_back(ok);
        };

        client.get(key, GetCallback {[capture = std::move(capture)](const auto&) { return true; }}, done);
        client.put(key, Value {"pending"}, done);
        CPPUNIT_ASSERT(results.empty());

        client.shutdown(
            [&] {
                stopped = true;
                CPPUNIT_ASSERT(results == std::vector<bool>(2, false));
                CPPUNIT_ASSERT(lifetime.expired());
            },
            stop);
        CPPUNIT_ASSERT(stopped);
        client.periodic(nullptr, 0, {}, clock::now());
        client.shutdown({}, stop);
        CPPUNIT_ASSERT(results == std::vector<bool>(2, false));
    }
}

void
DhtProxyClientTester::testGetReleasesCallbacksOnCompletion()
{
    auto capture = std::make_shared<int>();
    std::weak_ptr<int> lifetime = capture;
    unsigned resultCalls = 0, doneCalls = 0;
    bool releasedBeforeDone = false;
    DhtProxyClient client({}, {}, [] {}, "", "OpenDHT-Test", "");
    client.httpContext_.stop();
    client.httpClientThread_.join();
    const auto key = InfoHash::get("proxy-get-lifetime");
    client.get(key,
               GetCallback {[&, capture = std::move(capture)](const auto&) {
                   ++resultCalls;
                   return true;
               }},
               [&](bool ok) {
                   CPPUNIT_ASSERT(ok);
                   ++doneCalls;
                   releasedBeforeDone = lifetime.expired();
               });

    // Keep the HTTP request alive past completion and drive its callbacks without a server.
    CPPUNIT_ASSERT_EQUAL(size_t {1}, client.requests_.size());
    auto request = client.requests_.begin()->second;
    auto body = Json::writeString(client.jsonBuilder_, Value {"value"}.toJson()) + '\n';
    request->cbs_.on_body(body.data(), body.size());
    request->response_.status_code = 200;
    request->terminate({});
    client.periodic(nullptr, 0, {}, clock::now());
    CPPUNIT_ASSERT_EQUAL(1u, resultCalls);
    CPPUNIT_ASSERT_EQUAL(1u, doneCalls);
    CPPUNIT_ASSERT(releasedBeforeDone);
}

} // namespace test
