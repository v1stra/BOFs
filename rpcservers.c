/*
 * RPC Servers Enumeration BOF
 * ----------------------------
 * Enumerates all RPC servers listening on the local host
 */

#include <windows.h>
#include <stdio.h>
#include "beacon.h"

/* RPC API declarations */
DECLSPEC_IMPORT RPC_STATUS RPC_ENTRY RPCRT4$RpcMgmtEpEltInqBegin(
	RPC_BINDING_HANDLE EpBinding,
	unsigned long InquiryType,
	RPC_IF_ID *IfId,
	unsigned long VersOption,
	UUID *ObjectUuid,
	RPC_EP_INQ_HANDLE *InquiryContext
);

DECLSPEC_IMPORT RPC_STATUS RPC_ENTRY RPCRT4$RpcMgmtEpEltInqNext(
	RPC_EP_INQ_HANDLE InquiryContext,
	RPC_IF_ID *IfId,
	RPC_BINDING_HANDLE *Binding,
	UUID *ObjectUuid,
	RPC_CSTR *Annotation
);

DECLSPEC_IMPORT RPC_STATUS RPC_ENTRY RPCRT4$RpcMgmtEpEltInqDone(
	RPC_EP_INQ_HANDLE *InquiryContext
);

DECLSPEC_IMPORT RPC_STATUS RPC_ENTRY RPCRT4$RpcBindingToStringBindingA(
	RPC_BINDING_HANDLE Binding,
	RPC_CSTR *StringBinding
);

DECLSPEC_IMPORT RPC_STATUS RPC_ENTRY RPCRT4$UuidToStringA(
	const UUID *Uuid,
	RPC_CSTR *StringUuid
);

DECLSPEC_IMPORT RPC_STATUS RPC_ENTRY RPCRT4$RpcStringFreeA(
	RPC_CSTR *String
);

DECLSPEC_IMPORT RPC_STATUS RPC_ENTRY RPCRT4$RpcBindingFree(
	RPC_BINDING_HANDLE *Binding
);

void go(char *args, int len) {
	RPC_EP_INQ_HANDLE inquiryContext = NULL;
	RPC_IF_ID ifId;
	RPC_BINDING_HANDLE binding = NULL;
	UUID objectUuid;
	RPC_CSTR annotation = NULL;
	RPC_CSTR stringBinding = NULL;
	RPC_CSTR uuidString = NULL;
	RPC_STATUS status;
	int count = 0;

	BeaconPrintf(CALLBACK_OUTPUT, "[*] Enumerating RPC servers on local host...\n\n");

	/* Begin enumeration of endpoint mapper elements */
	status = RPCRT4$RpcMgmtEpEltInqBegin(
		NULL,						/* Local endpoint mapper */
		RPC_C_EP_ALL_ELTS,			/* All elements */
		NULL,						/* All interfaces */
		RPC_C_VERS_ALL,				/* All versions */
		NULL,						/* All objects */
		&inquiryContext
	);

	if (status != RPC_S_OK) {
		BeaconPrintf(CALLBACK_ERROR, "[-] RpcMgmtEpEltInqBegin failed with error: 0x%x\n", status);
		return;
	}

	BeaconPrintf(CALLBACK_OUTPUT, "%-40s %-10s %-10s %-s\n",
		"Interface UUID", "Version", "Obj UUID", "Binding");
	BeaconPrintf(CALLBACK_OUTPUT, "%s\n",
		"================================================================================");

	/* Enumerate all RPC endpoints */
	while (1) {
		status = RPCRT4$RpcMgmtEpEltInqNext(
			inquiryContext,
			&ifId,
			&binding,
			&objectUuid,
			&annotation
		);

		if (status == RPC_S_OK) {
			count++;

			/* Convert interface UUID to string */
			status = RPCRT4$UuidToStringA(&ifId.Uuid, &uuidString);
			if (status == RPC_S_OK && uuidString != NULL) {
				BeaconPrintf(CALLBACK_OUTPUT, "%s  ", uuidString);
				RPCRT4$RpcStringFreeA(&uuidString);
			} else {
				BeaconPrintf(CALLBACK_OUTPUT, "%-40s  ", "N/A");
			}

			/* Print version */
			BeaconPrintf(CALLBACK_OUTPUT, "%d.%-8d ",
				ifId.VersMajor, ifId.VersMinor);

			/* Convert object UUID to string */
			status = RPCRT4$UuidToStringA(&objectUuid, &uuidString);
			if (status == RPC_S_OK && uuidString != NULL) {
				BeaconPrintf(CALLBACK_OUTPUT, "%s  ", uuidString);
				RPCRT4$RpcStringFreeA(&uuidString);
			} else {
				BeaconPrintf(CALLBACK_OUTPUT, "%-10s  ", "N/A");
			}

			/* Convert binding to string */
			status = RPCRT4$RpcBindingToStringBindingA(binding, &stringBinding);
			if (status == RPC_S_OK && stringBinding != NULL) {
				BeaconPrintf(CALLBACK_OUTPUT, "%s", stringBinding);
				RPCRT4$RpcStringFreeA(&stringBinding);
			}

			/* Print annotation if available */
			if (annotation != NULL && *annotation != '\0') {
				BeaconPrintf(CALLBACK_OUTPUT, " (%s)", annotation);
			}

			BeaconPrintf(CALLBACK_OUTPUT, "\n");

			/* Free the binding handle */
			if (binding != NULL) {
				RPCRT4$RpcBindingFree(&binding);
				binding = NULL;
			}

			/* Free annotation if it was allocated */
			if (annotation != NULL) {
				RPCRT4$RpcStringFreeA(&annotation);
				annotation = NULL;
			}
		}
		else if (status == RPC_X_NO_MORE_ENTRIES) {
			/* No more entries */
			break;
		}
		else {
			BeaconPrintf(CALLBACK_ERROR, "[-] RpcMgmtEpEltInqNext failed with error: 0x%x\n", status);
			break;
		}
	}

	/* Clean up */
	RPCRT4$RpcMgmtEpEltInqDone(&inquiryContext);

	BeaconPrintf(CALLBACK_OUTPUT, "\n[+] Total RPC servers found: %d\n", count);
}
