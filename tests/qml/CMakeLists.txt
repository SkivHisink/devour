qt_add_executable(
    devour_qml_tests
    "${CMAKE_CURRENT_SOURCE_DIR}/../qt/ApplicationControllerQuickTest.cpp"
)

set_target_properties(
    devour_qml_tests
    PROPERTIES
        WIN32_EXECUTABLE FALSE
)

target_compile_definitions(
    devour_qml_tests
    PRIVATE
        QUICK_TEST_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}"
)

target_link_libraries(
    devour_qml_tests
    PRIVATE
        devour_application
        devour_test_uiplugin
        Qt6::Quick
        Qt6::QuickControls2
        ${DEVOUR_QT_QUICKSHAPES_LINK_TARGET}
        Qt6::QuickTest
        Qt6::Test
)

target_compile_features(devour_qml_tests PRIVATE cxx_std_20)
devour_enable_warnings(devour_qml_tests)

# The offscreen screenshots use the real application shell and its public
# visual assets; no production lifecycle or network composition is started.
file(GLOB DEVOUR_HOME_RENDER_FLAGS "${CMAKE_SOURCE_DIR}/app/flags/*.png")
qt_add_resources(devour_qml_tests devour_home_render_assets
    PREFIX "/devour"
    BASE "${CMAKE_SOURCE_DIR}/app"
    FILES "${CMAKE_SOURCE_DIR}/app/tray-icon.png"
          "${CMAKE_SOURCE_DIR}/app/countries.json"
          ${DEVOUR_HOME_RENDER_FLAGS})

if(DEVOUR_WINDOWS_STATIC_QT)
    # A static Qt links only the default (windows) platform plugin; this test
    # runs with QT_QPA_PLATFORM=offscreen.
    if(NOT TARGET Qt6::QOffscreenIntegrationPlugin)
        message(FATAL_ERROR "Static Qt lacks the offscreen platform plugin required by devour_qml_tests")
    endif()
    qt_import_plugins(devour_qml_tests INCLUDE Qt6::QOffscreenIntegrationPlugin)
    # Static QML plugins are linked only for imports the scanner sees. The
    # components under test import QtQuick.Controls.Basic, Layouts, Dialogs
    # and Shapes from the production tree, not from these test files.
    set_target_properties(
        devour_qml_tests
        PROPERTIES
            QT_QML_IMPORT_SCANNER_EXTRA_ROOT_PATHS
                "${CMAKE_SOURCE_DIR}/qml"
    )
endif()

# The application draft editor uses real local settings and inert DNS only.
if(WIN32)
qt_add_executable(devour_qml_application_split_tests
    "${CMAKE_CURRENT_SOURCE_DIR}/../qt/ApplicationSplitQuickTest.cpp"
    "${CMAKE_SOURCE_DIR}/app/ApplicationSplitDraft.cpp"
    "${CMAKE_SOURCE_DIR}/app/ApplicationSplitDraft.h"
    "${CMAKE_SOURCE_DIR}/app/InverseSplitDraft.cpp"
    "${CMAKE_SOURCE_DIR}/app/InverseSplitDraft.h"
    "${CMAKE_SOURCE_DIR}/app/SplitTunnelController.cpp"
    "${CMAKE_SOURCE_DIR}/app/SplitTunnelController.h")
set_target_properties(devour_qml_application_split_tests PROPERTIES WIN32_EXECUTABLE FALSE)
target_include_directories(devour_qml_application_split_tests PRIVATE "${CMAKE_SOURCE_DIR}")
target_compile_definitions(devour_qml_application_split_tests PRIVATE
    QUICK_TEST_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}"
    DEVOUR_SPLIT_TEST_ROOT="${CMAKE_CURRENT_BINARY_DIR}/app-split-test-data")
target_link_libraries(devour_qml_application_split_tests PRIVATE
    devour_core devour_test_uiplugin Qt6::Core Qt6::Network Qt6::Quick
    Qt6::QuickControls2 ${DEVOUR_QT_QUICKSHAPES_LINK_TARGET} Qt6::QuickTest Qt6::Test)
target_compile_features(devour_qml_application_split_tests PRIVATE cxx_std_20)
devour_enable_warnings(devour_qml_application_split_tests)
set(DEVOUR_APP_SPLIT_TEST_TRANSLATIONS)
foreach(language IN ITEMS ru en de fr hi zh es)
    list(APPEND DEVOUR_APP_SPLIT_TEST_TRANSLATIONS "${CMAKE_SOURCE_DIR}/app/i18n/devour_${language}.qm")
endforeach()
qt_add_resources(devour_qml_application_split_tests devour_app_split_test_translations
    PREFIX "/devour/i18n" BASE "${CMAKE_SOURCE_DIR}/app/i18n"
    FILES ${DEVOUR_APP_SPLIT_TEST_TRANSLATIONS})
if(DEVOUR_WINDOWS_STATIC_QT)
    qt_import_plugins(devour_qml_application_split_tests INCLUDE Qt6::QOffscreenIntegrationPlugin)
    set_target_properties(devour_qml_application_split_tests PROPERTIES
        QT_QML_IMPORT_SCANNER_EXTRA_ROOT_PATHS "${CMAKE_SOURCE_DIR}/qml")
endif()
add_test(NAME qml-application-split-draft COMMAND devour_qml_application_split_tests
    -input "${CMAKE_CURRENT_SOURCE_DIR}/ApplicationSplitDraft.qml")
add_test(NAME qml-inverse-split-draft COMMAND devour_qml_application_split_tests
    -input "${CMAKE_CURRENT_SOURCE_DIR}/InverseSplitDraft.qml")
set_tests_properties(qml-application-split-draft qml-inverse-split-draft PROPERTIES
    ENVIRONMENT "QT_QPA_PLATFORM=offscreen;QT_QUICK_BACKEND=software;QT_FORCE_STDERR_LOGGING=1;QT_LOGGING_TO_CONSOLE=1;QML_DISABLE_DISK_CACHE=1"
    TIMEOUT 60)
if(WIN32)
    # Static Qt startup and software rendering take longer on a loaded host.
    set_tests_properties(qml-application-split-draft qml-inverse-split-draft PROPERTIES TIMEOUT 120)
endif()
endif()

# Language switching has no application composition, service or network.
qt_add_executable(devour_qml_language_tests
    "${CMAKE_CURRENT_SOURCE_DIR}/../qt/AppLanguageQuickTest.cpp"
    "${CMAKE_SOURCE_DIR}/app/AppPreferences.cpp"
    "${CMAKE_SOURCE_DIR}/app/AppPreferences.h"
    "${CMAKE_SOURCE_DIR}/app/SignInIntegration.cpp"
    "${CMAKE_SOURCE_DIR}/app/SignInIntegration.h"
    "${CMAKE_SOURCE_DIR}/src/client_runtime/RuntimeLanguagePreferences.cpp"
    "${CMAKE_SOURCE_DIR}/src/client_runtime/RuntimeLanguagePreferences.h")
set_target_properties(devour_qml_language_tests PROPERTIES WIN32_EXECUTABLE FALSE)
target_include_directories(devour_qml_language_tests PRIVATE
    "${CMAKE_SOURCE_DIR}" "${CMAKE_SOURCE_DIR}/src")
target_compile_definitions(devour_qml_language_tests PRIVATE
    QUICK_TEST_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}"
    DEVOUR_LANGUAGE_SOURCE_ROOT="${CMAKE_SOURCE_DIR}"
    DEVOUR_LANGUAGE_TEST_TMP="${CMAKE_CURRENT_BINARY_DIR}/language-test-tmp")
target_link_libraries(devour_qml_language_tests PRIVATE
    devour_test_uiplugin
    Qt6::Quick Qt6::QuickControls2 ${DEVOUR_QT_QUICKSHAPES_LINK_TARGET}
    Qt6::QuickTest Qt6::Test)
target_compile_features(devour_qml_language_tests PRIVATE cxx_std_20)
devour_enable_warnings(devour_qml_language_tests)

set(DEVOUR_LANGUAGE_TEST_TRANSLATIONS)
foreach(language IN ITEMS ru en de fr hi zh es)
    list(APPEND DEVOUR_LANGUAGE_TEST_TRANSLATIONS
        "${CMAKE_SOURCE_DIR}/app/i18n/devour_${language}.qm")
endforeach()
qt_add_resources(devour_qml_language_tests devour_language_test_translations
    PREFIX "/devour/i18n"
    BASE "${CMAKE_SOURCE_DIR}/app/i18n"
    FILES ${DEVOUR_LANGUAGE_TEST_TRANSLATIONS})
if(WIN32)
    target_link_libraries(devour_qml_language_tests PRIVATE advapi32 shell32)
endif()
if(DEVOUR_WINDOWS_STATIC_QT)
    qt_import_plugins(devour_qml_language_tests INCLUDE Qt6::QOffscreenIntegrationPlugin)
    set_target_properties(devour_qml_language_tests PROPERTIES
        QT_QML_IMPORT_SCANNER_EXTRA_ROOT_PATHS "${CMAKE_SOURCE_DIR}/qml")
endif()
add_test(NAME qml-languages COMMAND devour_qml_language_tests
    -input "${CMAKE_CURRENT_SOURCE_DIR}/LanguageSwitching.qml")
add_test(NAME qml-xray-entry-options COMMAND devour_qml_language_tests
    -input "${CMAKE_CURRENT_SOURCE_DIR}/XrayEntryOptions.qml")
add_test(NAME qml-premium-routing COMMAND devour_qml_language_tests
    -input "${CMAKE_CURRENT_SOURCE_DIR}/PremiumRouting.qml")
set_tests_properties(qml-premium-routing PROPERTIES
    ENVIRONMENT "QT_QPA_PLATFORM=offscreen;QT_QUICK_BACKEND=software;QT_FORCE_STDERR_LOGGING=1;QT_LOGGING_TO_CONSOLE=1;QML_DISABLE_DISK_CACHE=1"
    TIMEOUT 45)
set_tests_properties(qml-xray-entry-options PROPERTIES
    ENVIRONMENT "QT_QPA_PLATFORM=offscreen;QT_QUICK_BACKEND=software;QT_FORCE_STDERR_LOGGING=1;QT_LOGGING_TO_CONSOLE=1;QML_DISABLE_DISK_CACHE=1"
    TIMEOUT 45)
add_test(NAME qml-update-notice COMMAND devour_qml_language_tests
    -input "${CMAKE_CURRENT_SOURCE_DIR}/tst_UpdateNotice.qml")
add_test(NAME qml-privacy COMMAND devour_qml_language_tests
    -input "${CMAKE_CURRENT_SOURCE_DIR}/tst_PrivacyPage.qml")
add_test(NAME qml-tray-recovery COMMAND devour_qml_language_tests
    -input "${CMAKE_CURRENT_SOURCE_DIR}/TrayRecovery.qml")
add_test(NAME qml-local-network COMMAND devour_qml_language_tests
    -input "${CMAKE_CURRENT_SOURCE_DIR}/tst_LocalNetworkPage.qml")
add_test(NAME qml-routing-rules COMMAND devour_qml_language_tests
    -input "${CMAKE_CURRENT_SOURCE_DIR}/tst_RoutingRulesPage.qml")
set_tests_properties(qml-routing-rules PROPERTIES
    ENVIRONMENT "QT_QPA_PLATFORM=offscreen;QT_QUICK_BACKEND=software;QT_FORCE_STDERR_LOGGING=1;QT_LOGGING_TO_CONSOLE=1;QML_DISABLE_DISK_CACHE=1"
    TIMEOUT 90)
if(WIN32)
    # The complete offscreen suite, including maximum-size rules, can exceed 90 seconds.
    set_tests_properties(qml-routing-rules PROPERTIES TIMEOUT 150)
endif()
add_test(NAME qml-server-directory COMMAND devour_qml_language_tests
    -input "${CMAKE_CURRENT_SOURCE_DIR}/ServerDirectory.qml")
add_test(NAME qml-mods-search COMMAND devour_qml_language_tests
    -input "${CMAKE_CURRENT_SOURCE_DIR}/ModsSearch.qml")
set_tests_properties(qml-server-directory qml-mods-search PROPERTIES
    ENVIRONMENT "QT_QPA_PLATFORM=offscreen;QT_QUICK_BACKEND=software;QT_FORCE_STDERR_LOGGING=1;QT_LOGGING_TO_CONSOLE=1;QML_DISABLE_DISK_CACHE=1"
    TIMEOUT 30)
add_test(NAME qml-own-network-import-languages COMMAND devour_qml_language_tests
    -input "${CMAKE_CURRENT_SOURCE_DIR}/tst_KeyPool.qml")
set_tests_properties(qml-own-network-import-languages PROPERTIES
    ENVIRONMENT "QT_QPA_PLATFORM=offscreen;QT_QUICK_BACKEND=software;QT_FORCE_STDERR_LOGGING=1;QT_LOGGING_TO_CONSOLE=1;QML_DISABLE_DISK_CACHE=1"
    TIMEOUT 90)
set_tests_properties(qml-local-network PROPERTIES
    ENVIRONMENT "QT_QPA_PLATFORM=offscreen;QT_QUICK_BACKEND=software;QT_FORCE_STDERR_LOGGING=1;QT_LOGGING_TO_CONSOLE=1;QML_DISABLE_DISK_CACHE=1"
    TIMEOUT 60)
set_tests_properties(qml-update-notice qml-privacy qml-tray-recovery PROPERTIES
    ENVIRONMENT "QT_QPA_PLATFORM=offscreen;QT_QUICK_BACKEND=software;QT_FORCE_STDERR_LOGGING=1;QT_LOGGING_TO_CONSOLE=1;QML_DISABLE_DISK_CACHE=1"
    TIMEOUT 45)
set_tests_properties(qml-languages PROPERTIES
    ENVIRONMENT "QT_QPA_PLATFORM=offscreen;QT_QUICK_BACKEND=software;QT_FORCE_STDERR_LOGGING=1;QT_LOGGING_TO_CONSOLE=1;QML_DISABLE_DISK_CACHE=1"
    TIMEOUT 90)
if(WIN32)
    set_tests_properties(qml-languages qml-xray-entry-options qml-premium-routing
        qml-local-network qml-routing-rules qml-own-network-import-languages PROPERTIES
        ENVIRONMENT_MODIFICATION "PATH=path_list_prepend:${DEVOUR_QT_BINARY_DIRECTORY}")
endif()

qt_add_executable(devour_application_language_tests
    "${CMAKE_CURRENT_SOURCE_DIR}/../qt/ApplicationControllerLanguageTests.cpp")
set_target_properties(devour_application_language_tests PROPERTIES WIN32_EXECUTABLE FALSE)
target_link_libraries(devour_application_language_tests PRIVATE devour_application Qt6::Core Qt6::Qml)
target_compile_features(devour_application_language_tests PRIVATE cxx_std_20)
target_compile_definitions(devour_application_language_tests PRIVATE
    DEVOUR_LANGUAGE_TEST_TMP="${CMAKE_CURRENT_BINARY_DIR}/controller-language-test-tmp")
devour_enable_warnings(devour_application_language_tests)
qt_add_resources(devour_application_language_tests devour_controller_language_countries
    PREFIX "/devour" BASE "${CMAKE_SOURCE_DIR}/app"
    FILES "${CMAKE_SOURCE_DIR}/app/countries.json")
qt_add_resources(devour_application_language_tests devour_controller_language_translations
    PREFIX "/devour/i18n" BASE "${CMAKE_SOURCE_DIR}/app/i18n"
    FILES ${DEVOUR_LANGUAGE_TEST_TRANSLATIONS})
add_test(NAME application-languages COMMAND devour_application_language_tests)
set_tests_properties(application-languages PROPERTIES TIMEOUT 45)

add_test(NAME qml-application-controller COMMAND devour_qml_tests)
# This target runs the complete QML directory, including the timed lifecycle
# fixtures. Its full run exceeds CTest's default 120-second budget.
set_tests_properties(qml-application-controller PROPERTIES TIMEOUT 600)
add_test(NAME qml-key-pool COMMAND devour_qml_tests
    -input "${CMAKE_CURRENT_SOURCE_DIR}/tst_KeyPool.qml")
add_test(NAME qml-android-ui COMMAND devour_qml_tests
    -input "${CMAKE_CURRENT_SOURCE_DIR}/tst_AndroidUi.qml")
add_test(NAME android-ui-resources COMMAND "${CMAKE_COMMAND}"
    -P "${CMAKE_CURRENT_SOURCE_DIR}/../cmake/AndroidUiResourcesContractTests.cmake")
add_test(NAME qml-android-home COMMAND devour_qml_tests
    -input "${CMAKE_CURRENT_SOURCE_DIR}/tst_HomePage.qml"
    HomePageApplicationController::test_exitCountryUsesBundledBitmapFlag
    HomePageApplicationController::test_serverDescriptionsFollowLanguageAtNarrowWidths
    HomePageApplicationController::test_firstTouchStartsAndStopsConnection)

add_test(NAME qml-self-hosted-install COMMAND devour_qml_tests
    -input "${CMAKE_CURRENT_SOURCE_DIR}/tst_SelfHostedInstallDialog.qml")
set_tests_properties(qml-self-hosted-install PROPERTIES TIMEOUT 60
    ENVIRONMENT "QT_QPA_PLATFORM=offscreen;QT_QUICK_BACKEND=software;QML_DISABLE_DISK_CACHE=1")
if(WIN32)
    set_tests_properties(qml-self-hosted-install PROPERTIES
        ENVIRONMENT_MODIFICATION "PATH=path_list_prepend:${DEVOUR_QT_BINARY_DIRECTORY}")
endif()
set_tests_properties(qml-key-pool PROPERTIES TIMEOUT 60
    ENVIRONMENT "QT_QPA_PLATFORM=offscreen;QT_QUICK_BACKEND=software;QML_DISABLE_DISK_CACHE=1")
if(WIN32)
    set_tests_properties(qml-key-pool PROPERTIES
        ENVIRONMENT_MODIFICATION "PATH=path_list_prepend:${DEVOUR_QT_BINARY_DIRECTORY}")
endif()
add_test(NAME qml-startup-connect COMMAND devour_qml_tests
    -input "${CMAKE_CURRENT_SOURCE_DIR}/tst_HomePage.qml"
    HomePageApplicationController::test_startupAutoConnectAlreadyReady)
set_tests_properties(qml-startup-connect PROPERTIES TIMEOUT 60
    FAIL_REGULAR_EXPRESSION "SKIP   :"
    ENVIRONMENT "QT_QPA_PLATFORM=offscreen;QT_QUICK_BACKEND=software;QT_FORCE_STDERR_LOGGING=1;QT_LOGGING_TO_CONSOLE=1;QML_DISABLE_DISK_CACHE=1")
if(WIN32)
    set_tests_properties(qml-startup-connect PROPERTIES
        ENVIRONMENT_MODIFICATION "PATH=path_list_prepend:${DEVOUR_QT_BINARY_DIRECTORY}")
endif()
add_test(NAME qml-exit-failover COMMAND devour_qml_tests
    -input "${CMAKE_CURRENT_SOURCE_DIR}/tst_HomePage.qml"
    HomePageApplicationController::test_temporaryExitShowsOnlyFreshDifferentAuthoritativeCountry)
set_tests_properties(qml-exit-failover PROPERTIES TIMEOUT 60
    ENVIRONMENT "QT_QPA_PLATFORM=offscreen;QT_QUICK_BACKEND=software;QT_FORCE_STDERR_LOGGING=1;QT_LOGGING_TO_CONSOLE=1;QML_DISABLE_DISK_CACHE=1")
if(WIN32)
    set_tests_properties(qml-exit-failover PROPERTIES
        ENVIRONMENT_MODIFICATION "PATH=path_list_prepend:${DEVOUR_QT_BINARY_DIRECTORY}")
endif()
add_test(NAME qml-home-main COMMAND devour_qml_tests
    -input "${CMAKE_CURRENT_SOURCE_DIR}/tst_HomePage.qml"
    HomePageApplicationController::test_mainBeforeActivationUsesPowerCircle
    HomePageApplicationController::test_mainMetadataFailuresDoNotCreateBanners
    HomePageApplicationController::test_mainKeepsProtocolsAndOneConnectError
    HomePageApplicationController::test_mainCachedProfileRemainsUsableWhenPolicyExpires
    HomePageApplicationController::test_mainServiceRecoveryResumesAfterIdleAndOnline
    HomePageApplicationController::test_homeAndTrayExposeReleaseInRecoveryAndSafeMode
    HomePageApplicationController::test_releaseTravelsWhileSerialConnectIsInFlight
    HomePageApplicationController::test_mainUnavailableExplainsRequiredUpdate
    HomePageApplicationController::test_cachedProfileServiceStartupKeepsRouteAndShowsNeutralState
    HomePageApplicationController::test_updateNoticeDoesNotShrinkHome
    HomePageApplicationController::test_stoppedVpnShowsCleanupAndEnablesConnectWhenItFinishes
    HomePageApplicationController::test_unadoptedSessionDuringPendingDiscoveryKeepsStop)
add_test(NAME qml-settings-simple COMMAND devour_qml_tests
    -input "${CMAKE_CURRENT_SOURCE_DIR}/tst_SettingsPages.qml"
    SimpleSettingsPages::test_updateCheckShowsItsStateAndRunsOnRequest
    SimpleSettingsPages::test_resetIsToldAboutEveryOwnerOfSettings
    SimpleSettingsPages::test_privacyPolicyOpensFromAbout
    SimpleSettingsPages::test_privacyNoticeBlocksTheAppUntilAccepted
    SimpleSettingsPages::test_serversTabOwnsProviderSections
    SimpleSettingsPages::test_settingsAndKeysStaySimpleBeforeActivation
    SimpleSettingsPages::test_connectionBeforeAndAfterActivation
    SimpleSettingsPages::test_applicationNormalHasMarginsAndNoAccounts
    SimpleSettingsPages::test_protectionPollKeepsLayoutAndRecoveryNeedsActualState
    SimpleSettingsPages::test_threeProtectionModesApplyImmediatelyAndSurvivePolling
    SimpleSettingsPages::test_disableBlockingRemainsAvailableDuringSlowConnect)
add_test(NAME qml-access-key-v2 COMMAND devour_qml_tests
    -input "${CMAKE_CURRENT_SOURCE_DIR}/tst_HomePage.qml"
    HomePageApplicationController::test_accessKeyFormGatesOnTheParser
    HomePageApplicationController::test_unsupportedInviteRequiresProviderAccessKey
    HomePageApplicationController::test_oldAccessKeyExplainsReplacementWithoutSendingAnything
    HomePageApplicationController::test_keyFormRetainsInputAcrossActivation)
add_test(NAME qml-access-key-input COMMAND devour_qml_tests
    -input "${CMAKE_CURRENT_SOURCE_DIR}/tst_AccessKeyV2.qml"
    AccessKeyInputV2::test_pasteKeyboardMenuAndButton
    AccessKeyInputV2::test_inlineKeyActionsClearAndPasteAgain
    AccessKeyInputV2::test_failedAndPendingCanAcceptAnotherKey
    AccessKeyInputV2::test_busyReplaceAndBoundedRecoveryRemainResponsive
    AccessKeyInputV2::test_pending503AnotherKeyActivatesNewKey
    AccessKeyInputV2::test_simpleKeyStates
    AccessKeyInputV2::test_otherConnectionMethodsAreExplicit
    AccessKeyInputV2::test_activatedReactivationIsExplicitAndShowsRefusal
    AccessKeyInputV2::test_activatedAnotherKeyKeepsWorkingProfile)
add_test(NAME qml-openvpn-optional COMMAND devour_qml_tests
    -input "${CMAKE_CURRENT_SOURCE_DIR}/tst_OpenVpnLanDialog.qml"
    PrimaryParentOpenVpnLanDialog::test_persistentUnavailableReasonNeedsNoGuiInstallAttempt
    PrimaryParentOpenVpnLanDialog::test_foreignOpenVpnNeverOffersReplacement
    PrimaryParentOpenVpnLanDialog::test_selectedCertWithoutExactNameWarnsAndRemainsUsable)
add_test(NAME qml-protection-consent COMMAND devour_qml_tests
    -input "${CMAKE_CURRENT_SOURCE_DIR}/tst_ProtectionPanel.qml"
    ProtectionPanelFakeRuntime::test_strictModeNeedsExplicitConfirmation)
add_test(NAME qml-pairing-paste-boundary COMMAND devour_qml_tests
    -input "${CMAKE_CURRENT_SOURCE_DIR}/tst_PairingPanel.qml"
    PairingPanelFakeRuntime::test_pastedCodeIsNotTruncatedAndWhitespaceIsAccepted)
add_test(NAME qml-optional-catalog-retention COMMAND devour_qml_tests
    -input "${CMAKE_CURRENT_SOURCE_DIR}/tst_HomePage.qml"
    HomePageApplicationController::test_signedCatalogFiltersManualProtocols)
add_test(NAME qml-home-standby COMMAND devour_qml_tests
    -input "${CMAKE_CURRENT_SOURCE_DIR}/tst_HomePage.qml"
    HomePageApplicationController::test_standbyIgnoresActiveProtocolPinButHonorsEntryPool
    HomePageApplicationController::test_mixedStandbyShowsRealProtocolAndHonorsPoolWithPrimaryPin
    HomePageApplicationController::test_awgActiveUsesAdvertisedWireGuardReserve
    HomePageApplicationController::test_awgActiveReportsStandbyUnavailable)
add_test(NAME qml-home-service-standby COMMAND devour_qml_tests
    -input "${CMAKE_CURRENT_SOURCE_DIR}/tst_HomeStandbyStatus.qml")
set_tests_properties(
    qml-application-controller qml-home-main qml-settings-simple qml-home-standby qml-home-service-standby qml-openvpn-optional qml-access-key-v2 qml-access-key-input
    qml-protection-consent qml-pairing-paste-boundary qml-optional-catalog-retention qml-android-ui qml-android-home
    PROPERTIES
        ENVIRONMENT
            "QT_QPA_PLATFORM=offscreen;QT_QUICK_BACKEND=software;QT_FORCE_STDERR_LOGGING=1;QT_LOGGING_TO_CONSOLE=1;QML_DISABLE_DISK_CACHE=1"
)

if(WIN32)
    set_tests_properties(
        qml-application-controller qml-home-main qml-settings-simple qml-home-standby qml-home-service-standby qml-openvpn-optional qml-access-key-v2 qml-access-key-input
        qml-protection-consent qml-pairing-paste-boundary qml-optional-catalog-retention qml-android-ui qml-android-home
        PROPERTIES
            ENVIRONMENT_MODIFICATION
                "PATH=path_list_prepend:${DEVOUR_QT_BINARY_DIRECTORY}"
    )
endif()
