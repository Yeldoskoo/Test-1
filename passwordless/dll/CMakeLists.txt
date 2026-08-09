cmake_minimum_required(VERSION 3.21)
project(EnterpriseCredentialProvider LANGUAGES CXX)

if(NOT MSVC)
    message(FATAL_ERROR "Проект собирается только компилятором MSVC (Visual Studio 2022+).")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(SOURCES
    src/Guids.cpp
    src/Util.cpp
    src/Logger.cpp
    src/Config.cpp
    src/CngManager.cpp
    src/QrEncoder.cpp
    src/NetworkManager.cpp
    src/LsaAuth.cpp
    src/Policy.cpp
    src/Credential.cpp
    src/CredentialSession.cpp
    src/Provider.cpp
    src/Filter.cpp
    src/Dll.cpp
)

set(HEADERS
    src/Common.h
    src/Util.h
    src/Logger.h
    src/Config.h
    src/CngManager.h
    src/QrEncoder.h
    src/NetworkManager.h
    src/LsaAuth.h
    src/Policy.h
    src/Guids.h
    src/Credential.h
    src/Provider.h
    src/Filter.h
)

add_library(EnterpriseCredentialProvider SHARED
    ${SOURCES}
    ${HEADERS}
    EnterpriseCredentialProvider.def
)

target_compile_definitions(EnterpriseCredentialProvider PRIVATE
    UNICODE
    _UNICODE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
    _WIN32_WINNT=0x0A00          # Windows 10/11
    SECURITY_WIN32
)

target_compile_options(EnterpriseCredentialProvider PRIVATE
    /W4
    /permissive-
    /GS                          # Buffer security check
    /guard:cf                    # Control Flow Guard
    /Zc:__cplusplus
    /sdl                         # Additional security checks
    $<$<CONFIG:Release>:/O2>
    $<$<CONFIG:Release>:/Zi>     # PDB для Release (диагностика на проде)
)

target_link_options(EnterpriseCredentialProvider PRIVATE
    /DEF:${CMAKE_CURRENT_SOURCE_DIR}/EnterpriseCredentialProvider.def
    /DYNAMICBASE
    /NXCOMPAT
    /guard:cf
    $<$<CONFIG:Release>:/DEBUG>
    $<$<CONFIG:Release>:/OPT:REF>
    $<$<CONFIG:Release>:/OPT:ICF>
)

target_link_libraries(EnterpriseCredentialProvider PRIVATE
    Ole32
    OleAut32
    Advapi32
    Crypt32
    Bcrypt
    Ncrypt
    Winhttp
    Secur32
    Credui
    Gdi32
    User32
    Wevtapi
    Netapi32
    Rpcrt4
    Shlwapi
    Shell32
)

set_target_properties(EnterpriseCredentialProvider PROPERTIES
    OUTPUT_NAME "EnterpriseCredentialProvider"
    PREFIX ""
)
