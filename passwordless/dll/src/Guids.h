// Guids.h — CLSID провайдера и фильтра.
// ВНИМАНИЕ: перед развёртыванием сгенерируйте СВОИ GUID командой
//   powershell -c "[guid]::NewGuid().ToString().ToUpper()"
// и синхронно замените их здесь и в Register.reg.
#pragma once
#include "Common.h"

// {A1F3C6D2-5B84-4E7C-9E1A-7D0F2B6C4A11}
DEFINE_GUID(CLSID_EnterpriseCredentialProvider,
    0xa1f3c6d2, 0x5b84, 0x4e7c, 0x9e, 0x1a, 0x7d, 0x0f, 0x2b, 0x6c, 0x4a, 0x11);

// {B2E4D7C3-6C95-4F8D-8F2B-8E1A3C7D5B22}
DEFINE_GUID(CLSID_EnterpriseCredentialProviderFilter,
    0xb2e4d7c3, 0x6c95, 0x4f8d, 0x8f, 0x2b, 0x8e, 0x1a, 0x3c, 0x7d, 0x5b, 0x22);

// CLSID штатного парольного провайдера Windows (скрывается фильтром
// при истёкшем грейс-периоде).
// {60B78E88-EAD8-445C-9CFD-0B87F74EA6CD}
DEFINE_GUID(CLSID_PasswordCredentialProvider,
    0x60b78e88, 0xead8, 0x445c, 0x9c, 0xfd, 0x0b, 0x87, 0xf7, 0x4e, 0xa6, 0xcd);

// {8FD7E19C-3BF7-489B-A72C-846AB3678C96} — Smartcard Credential Provider
DEFINE_GUID(CLSID_SmartcardCredentialProvider,
    0x8fd7e19c, 0x3bf7, 0x489b, 0xa7, 0x2c, 0x84, 0x6a, 0xb3, 0x67, 0x8c, 0x96);

// {CB82EA12-9F71-446D-89E1-8D0924E1256E} — PIN (Windows Hello) provider
DEFINE_GUID(CLSID_PinCredentialProvider,
    0xcb82ea12, 0x9f71, 0x446d, 0x89, 0xe1, 0x8d, 0x09, 0x24, 0xe1, 0x25, 0x6e);
