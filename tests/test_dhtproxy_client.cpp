// Copyright (c) 2014-2026 Savoir-faire Linux Inc.
// SPDX-License-Identifier: MIT

#include "test_dhtproxy_client.h"

#include <any>
#include <mutex>
#include <set>
#include <sstream>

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
DhtProxyClientTester::testPermanentPutsFollowTokenChanges()
{
#ifdef OPENDHT_PUSH_NOTIFICATIONS
    // Keep requests queued so the first token can arrive while a PUT is waiting for its ID.
    DhtProxyClient client({}, {}, [] {}, "", "OpenDHT-Test", "device", "", "", "huawei");
    client.httpContext_.stop();
    client.httpClientThread_.join();
    client.proxyUrl_ = "http://127.0.0.1:8080";
    client.statusIpv4_ = NodeStatus::Connected;
    auto key = InfoHash::get("proxy-rotate-put");
    auto complete = [](std::shared_ptr<dht::http::Request> request, Value::Id id) {
        request->response_.status_code = 200;
        request->response_.body = "{\"id\":\"" + std::to_string(id) + "\"}";
        request->terminate({});
    };
    Value existing {"existing"};
    existing.id = 42;
    client.put(key, std::move(existing), DoneCallback {}, time_point::max(), true);
    CPPUNIT_ASSERT_EQUAL(size_t {1}, client.requests_.size());
    Json::Value initial;
    std::istringstream(client.requests_.begin()->second->body_) >> initial;
    CPPUNIT_ASSERT(initial["permanent"].asBool());
    complete(client.requests_.begin()->second, 42);
    client.put(key, Value {"pending"}, DoneCallback {}, time_point::max(), true);
    CPPUNIT_ASSERT_EQUAL(size_t {1}, client.requests_.size());
    auto pending = client.requests_.begin()->second;

    // Completing configuration without a token cannot register a push destination.
    client.setPushNotificationTopic("cx.ring");
    client.setPushNotificationToken("");
    CPPUNIT_ASSERT_EQUAL(size_t {1}, client.requests_.size());
    client.setPushNotificationToken("first-token");
    client.setPushNotificationToken("first-token");
    CPPUNIT_ASSERT_EQUAL(size_t {2}, client.requests_.size());
    complete(pending, 43);

    std::set<std::string> ids;
    CPPUNIT_ASSERT_EQUAL(size_t {2}, client.requests_.size());
    for (const auto& [id, request] : client.requests_) {
        Json::Value body;
        std::istringstream(request->body_) >> body;
        ids.insert(body["id"].asString());
        const auto& route = body["permanent"];
        CPPUNIT_ASSERT_EQUAL(std::string("huawei"), route["platform"].asString());
        CPPUNIT_ASSERT_EQUAL(std::string("first-token"), route["key"].asString());
        CPPUNIT_ASSERT_EQUAL(std::string("cx.ring"), route["topic"].asString());
    }
    CPPUNIT_ASSERT((ids == std::set<std::string> {"42", "43"}));
    complete(client.requests_.begin()->second, 42);
    complete(client.requests_.begin()->second, 43);

    CPPUNIT_ASSERT(client.cancelPut(key, 43));
    client.setPushNotificationToken("rotated-token");
    CPPUNIT_ASSERT_EQUAL(size_t {1}, client.requests_.size());
    Json::Value refreshed;
    std::istringstream(client.requests_.begin()->second->body_) >> refreshed;
    CPPUNIT_ASSERT_EQUAL(std::string("42"), refreshed["id"].asString());
    CPPUNIT_ASSERT_EQUAL(std::string("rotated-token"), refreshed["permanent"]["key"].asString());
    CPPUNIT_ASSERT_EQUAL(std::string("huawei"), refreshed["permanent"]["platform"].asString());
#endif
}

} // namespace test