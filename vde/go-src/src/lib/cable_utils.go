package katnplib

//#include <stdlib.h>
//#include <cable.h>
import "C"
import (
	"fmt"
	"unsafe"
)

// NoCableEnd is the end of an endpoint which is not plugged in a cable.
const NoCableEnd = -1

/* Create the cable of a network in cable mode: it has no VDE switch, a thread of the plugin joins its two interfaces */
func CreateCable(netID string) (uintptr, error) {
	name := getSwitchName(netID)
	cName := C.CString(name)
	defer C.free(unsafe.Pointer(cName))

	cable := uintptr(C.cable_create(cName))
	if cable == 0 {
		return 0, fmt.Errorf("unable to create cable %s", name)
	}

	return cable, nil
}

func DeleteCable(cable uintptr) {
	C.cable_delete(C.uintptr_t(cable))
}

/*
Plug an interface of the current network namespace in the cable, before it is moved to the namespace nsPath.
Returns the end of the cable it took. An interface which is refused (a cable only has two ends) is deleted.
*/
func JoinCable(cable uintptr, interfaceName string, nsPath string) (int, error) {
	cInterface := C.CString(interfaceName)
	defer C.free(unsafe.Pointer(cInterface))
	cNs := C.CString(nsPath)
	defer C.free(unsafe.Pointer(cNs))

	var reason [256]C.char
	end := int(C.cable_join(C.uintptr_t(cable), cInterface, cNs, &reason[0], C.size_t(len(reason))))
	if end < 0 {
		return NoCableEnd, fmt.Errorf("unable to plug interface %s in the cable: %s", interfaceName, C.GoString(&reason[0]))
	}

	return end, nil
}

/* Unplug the interface from the cable and delete it, wherever it has been moved */
func LeaveCable(cable uintptr, end int) {
	C.cable_leave(C.uintptr_t(cable), C.int(end))
}
