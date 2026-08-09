// Guids.cpp — единственная единица трансляции, инстанцирующая GUID/PROPERTYKEY.
// В остальных .cpp DEFINE_GUID даёт только extern-объявления.
#define INITGUID
#include <initguid.h>

#include "Common.h"
#include <propkey.h>
#include "Guids.h"
