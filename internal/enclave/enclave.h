// What the C of this package's files shares: how a failure of the framework
// is carried out of a call, and the one lookup of an enclave key. Each file
// that has C includes it in its own preamble.
#ifndef TACITURN_ENCLAVE_H
#define TACITURN_ENCLAVE_H

#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <string.h>

// taciturn_error carries a CFError or an OSStatus out of a call: its code
// and its text.
typedef struct {
	long code;
	char message[256];
} taciturn_error;

static void taciturn_capture(CFErrorRef err, taciturn_error *out) {
	out->code = 0;
	out->message[0] = 0;
	if (err == NULL) {
		return;
	}
	out->code = CFErrorGetCode(err);
	CFStringRef description = CFErrorCopyDescription(err);
	if (description != NULL) {
		CFStringGetCString(description, out->message, sizeof out->message, kCFStringEncodingUTF8);
		CFRelease(description);
	}
	CFRelease(err);
}

static void taciturn_status(OSStatus status, taciturn_error *out) {
	out->code = status;
	out->message[0] = 0;
	if (status == errSecSuccess) {
		return;
	}
	CFStringRef text = SecCopyErrorMessageString(status, NULL);
	if (text != NULL) {
		CFStringGetCString(text, out->message, sizeof out->message, kCFStringEncodingUTF8);
		CFRelease(text);
	}
}

static CFMutableDictionaryRef taciturn_dictionary(void) {
	return CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
}

static CFStringRef taciturn_string(const char *text) {
	return CFStringCreateWithCString(NULL, text, kCFStringEncodingUTF8);
}

// taciturn_lookup finds the private enclave key labelled so in the
// data-protection keychain, which the framework scopes to the access
// groups this process is entitled to.
static SecKeyRef taciturn_lookup(const char *label, taciturn_error *e) {
	CFStringRef cflabel = taciturn_string(label);
	CFMutableDictionaryRef query = taciturn_dictionary();
	CFDictionarySetValue(query, kSecClass, kSecClassKey);
	CFDictionarySetValue(query, kSecAttrKeyClass, kSecAttrKeyClassPrivate);
	CFDictionarySetValue(query, kSecAttrTokenID, kSecAttrTokenIDSecureEnclave);
	CFDictionarySetValue(query, kSecAttrLabel, cflabel);
	CFDictionarySetValue(query, kSecUseDataProtectionKeychain, kCFBooleanTrue);
	CFDictionarySetValue(query, kSecReturnRef, kCFBooleanTrue);
	CFTypeRef ref = NULL;
	OSStatus status = SecItemCopyMatching(query, &ref);
	taciturn_status(status, e);
	CFRelease(query);
	CFRelease(cflabel);
	return status == errSecSuccess ? (SecKeyRef)ref : NULL;
}

#endif
