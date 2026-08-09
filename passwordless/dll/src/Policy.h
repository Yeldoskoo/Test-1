// Policy.h — определение типа учётной записи (локальная/доменная) и
// определение момента блокировки станции для «Политики 10 минут».
#pragma once
#include "Common.h"

namespace ecp {

class Policy {
public:
    // Локальная ли учётная запись (SID принадлежит домену этого компьютера).
    // sidString — SDDL-представление ("S-1-5-21-...").
    static bool IsLocalAccountSid(const std::wstring& sidString);

    // Локальное ли имя: ".\user", "COMPUTERNAME\user", "user" без домена
    // при отсутствии членства в домене.
    static bool IsLocalAccountName(const std::wstring& rawName);

    // Компьютер в домене AD?
    static bool IsMachineDomainJoined();

    // Секунд с момента блокировки рабочей станции (событие 4800 в журнале
    // Security). Возвращает false, если событие недоступно — вызывающий код
    // в этом случае обязан применить наиболее строгую политику.
    static bool SecondsSinceWorkstationLock(uint64_t& secondsAgo);

    // true -> простой пароль разрешён (грейс-период не истёк).
    static bool IsWithinGracePeriod(DWORD gracePeriodSeconds);
};

} // namespace ecp
