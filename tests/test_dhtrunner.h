// Copyright (c) 2014-2026 Savoir-faire Linux Inc.
// SPDX-License-Identifier: MIT
#pragma once

// cppunit
#include <cppunit/TestFixture.h>
#include <cppunit/extensions/HelperMacros.h>

#include <opendht/dhtrunner.h>

namespace test {

class DhtRunnerPushTester : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(DhtRunnerPushTester);
    CPPUNIT_TEST(testPushBeforeRun);
    CPPUNIT_TEST(testPushAfterJoin);
    CPPUNIT_TEST(testPushBurstAfterJoin);
    CPPUNIT_TEST(testPushWhileRunning);
    CPPUNIT_TEST_SUITE_END();

public:
    void testPushBeforeRun();
    void testPushAfterJoin();
    void testPushBurstAfterJoin();
    void testPushWhileRunning();
};

class DhtRunnerTester : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(DhtRunnerTester);
    CPPUNIT_TEST(testConstructors);
    CPPUNIT_TEST(testGetPut);
    CPPUNIT_TEST(testPutDuplicate);
    CPPUNIT_TEST(testPutOverride);
    CPPUNIT_TEST(testListen);
    CPPUNIT_TEST(testListenValueEdit);
    CPPUNIT_TEST(testListenLotOfBytes);
    CPPUNIT_TEST(testStoreEmptyValue);
    CPPUNIT_TEST(testIdOps);
    CPPUNIT_TEST(testImportValuesPreservesRemoteQuota);
    CPPUNIT_TEST(testExportValuesUsesSystemTime);
    CPPUNIT_TEST(testImportValuesPreservesStoredExpiration);
    CPPUNIT_TEST(testImportPermanentValueExpires);
    CPPUNIT_TEST(testBootstrapSetsConnectingState);
    CPPUNIT_TEST(testBootstrapThenPutNoRace);
    CPPUNIT_TEST(testBootstrapMissingNodeThenPutFails);
    CPPUNIT_TEST(testShutdownCompletesWithPendingPut);
    CPPUNIT_TEST(testShutdownAfterCancelledPut);
    CPPUNIT_TEST(testPutReleasesDoneCallbackBeforeShutdown);
    CPPUNIT_TEST(testRejectedLookupReleasesResultCallback);
    CPPUNIT_TEST(testJoinCompletesQueuedOperations);
    CPPUNIT_TEST(testListenFailureDoesNotInterruptDispatch);
    CPPUNIT_TEST(testJoinResolvesQueuedListen);
    CPPUNIT_TEST(testJoinCallbacksCanUseRunner);
    CPPUNIT_TEST(testJoinDoesNotQueueReentrantInfoRequests);
    CPPUNIT_TEST(testJoinCompletesStartedOperations);
    CPPUNIT_TEST(testShutdownStopCompletesPendingPing);
    CPPUNIT_TEST(testShutdownStopCompletesSignedPutDuringLookup);
#ifdef OPENDHT_PROXY_CLIENT
    CPPUNIT_TEST(testJoinCompletesProxyOperations);
    CPPUNIT_TEST(testProxyReplacementCompletesStartedOperations);
    CPPUNIT_TEST(testProxyRejectsUnsupportedOperations);
#endif
    CPPUNIT_TEST(testSavedPortFallback);
    CPPUNIT_TEST(testGetAfterListen);
    CPPUNIT_TEST(testListenDuplicatePut);
    CPPUNIT_TEST(testListenMultiSourceExpire);
    CPPUNIT_TEST(testListenEditChainThenExpire);
    CPPUNIT_TEST(testListenMultiValuePartialExpire);
    CPPUNIT_TEST_SUITE_END();

    dht::DhtRunner node1 {};
    dht::DhtRunner node2 {};

public:
    /**
     * Method automatically called before each test by CppUnit
     */
    void setUp();
    /**
     * Method automatically called after each test CppUnit
     */
    void tearDown();
    /**
     * Test the differents behaviors of constructors
     */
    void testConstructors();
    /**
     * Test get and put methods
     */
    void testGetPut();
    /**
     * Test get and multiple put
     */
    void testPutDuplicate();
    /**
     * Test get and multiple put with changing value
     */
    void testPutOverride();
    /**
     * Test listen method
     */
    void testListen();
    /**
     * Test methods requiring a node identity
     */
    void testIdOps();
    void testImportValuesPreservesRemoteQuota();
    void testExportValuesUsesSystemTime();
    void testImportValuesPreservesStoredExpiration();
    void testImportPermanentValueExpires();
    void testBootstrapSetsConnectingState();
    void testBootstrapThenPutNoRace();
    void testBootstrapMissingNodeThenPutFails();
    void testShutdownCompletesWithPendingPut();
    void testShutdownAfterCancelledPut();
    void testPutReleasesDoneCallbackBeforeShutdown();
    void testRejectedLookupReleasesResultCallback();
    void testJoinCompletesQueuedOperations();
    void testListenFailureDoesNotInterruptDispatch();
    void testJoinResolvesQueuedListen();
    void testJoinCompletesStartedOperations();
    void testShutdownStopCompletesPendingPing();
    void testShutdownStopCompletesSignedPutDuringLookup();
#ifdef OPENDHT_PROXY_CLIENT
    void testJoinCompletesProxyOperations();
    void testProxyReplacementCompletesStartedOperations();
    void testProxyRejectsUnsupportedOperations();
#endif
    void testSavedPortFallback();
    void testGetAfterListen();
    void testListenDuplicatePut();
    void testListenMultiSourceExpire();
    void testListenEditChainThenExpire();
    void testListenMultiValuePartialExpire();
    /**
     * Test that editing a value only triggers an add callback, no expire
     */
    void testListenValueEdit();
    /**
     * Test listen method with lot of datas
     */
    void testListenLotOfBytes();
    /**
     * Test storing an empty value
     */
    void testStoreEmptyValue();
    /**
     * Test multithread
     */
    void testMultithread();
    void testJoinCallbacksCanUseRunner();
    void testJoinDoesNotQueueReentrantInfoRequests();
};

} // namespace test
