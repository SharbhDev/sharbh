#include <jni.h>
#include <stdint.h>
#include <stdlib.h>

#include "srx_mobile.h"

/* Minimal JNI wrapper forwarding all 8 frozen srx_mobile.h symbols. */

static jbyteArray copy_and_free(JNIEnv *env, uint8_t *ptr, size_t len) {
    if (ptr == NULL || len == 0) {
        if (ptr != NULL) {
            srx_mobile_free_buf(ptr, len);
        }
        return (*env)->NewByteArray(env, 0);
    }
    if (len > (size_t)INT32_MAX) {
        srx_mobile_free_buf(ptr, len);
        return NULL;
    }
    jbyteArray out = (*env)->NewByteArray(env, (jsize)len);
    if (out != NULL) {
        (*env)->SetByteArrayRegion(env, out, 0, (jsize)len, (const jbyte *)ptr);
    }
    srx_mobile_free_buf(ptr, len);
    return out;
}

JNIEXPORT jint JNICALL
Java_dev_sharbh_app_ffi_SrxMobileBridge_nativeAbiVersion(JNIEnv *env, jclass clazz) {
    (void)env;
    (void)clazz;
    return (jint)srx_abi_version();
}

JNIEXPORT jlong JNICALL
Java_dev_sharbh_app_ffi_SrxMobileBridge_nativeCreate(JNIEnv *env, jclass clazz) {
    (void)env;
    (void)clazz;
    return (jlong)srx_mobile_create();
}

JNIEXPORT jint JNICALL
Java_dev_sharbh_app_ffi_SrxMobileBridge_nativeDestroy(JNIEnv *env, jclass clazz, jlong handle) {
    (void)env;
    (void)clazz;
    return (jint)srx_mobile_destroy((uint64_t)handle);
}

JNIEXPORT jbyteArray JNICALL
Java_dev_sharbh_app_ffi_SrxMobileBridge_nativeSendFrame(
    JNIEnv *env,
    jclass clazz,
    jlong handle,
    jbyteArray payload
) {
    (void)clazz;
    jsize in_len = payload != NULL ? (*env)->GetArrayLength(env, payload) : 0;
    if (in_len < 0) {
        return NULL;
    }
    jbyte *in_bytes = (in_len > 0) ? (*env)->GetByteArrayElements(env, payload, NULL) : NULL;
    if (in_len > 0 && in_bytes == NULL) {
        return NULL;
    }

    uint8_t *out_ptr = NULL;
    size_t out_len = 0;
    int32_t rc = srx_mobile_send_frame(
        (uint64_t)handle,
        (const uint8_t *)in_bytes,
        (size_t)in_len,
        &out_ptr,
        &out_len
    );

    if (in_bytes != NULL) {
        (*env)->ReleaseByteArrayElements(env, payload, in_bytes, JNI_ABORT);
    }

    if (rc != SRX_MOBILE_OK) {
        if (out_ptr != NULL) {
            srx_mobile_free_buf(out_ptr, out_len);
        }
        return NULL;
    }
    return copy_and_free(env, out_ptr, out_len);
}

JNIEXPORT jbyteArray JNICALL
Java_dev_sharbh_app_ffi_SrxMobileBridge_nativePollEvent(JNIEnv *env, jclass clazz, jlong handle) {
    (void)clazz;
    uint8_t *out_ptr = NULL;
    size_t out_len = 0;
    int32_t rc = srx_mobile_poll_event((uint64_t)handle, &out_ptr, &out_len);
    if (rc != SRX_MOBILE_OK || out_ptr == NULL || out_len == 0) {
        if (out_ptr != NULL) {
            srx_mobile_free_buf(out_ptr, out_len);
        }
        return NULL;
    }
    return copy_and_free(env, out_ptr, out_len);
}

JNIEXPORT jint JNICALL
Java_dev_sharbh_app_ffi_SrxMobileBridge_nativeLifecycle(
    JNIEnv *env,
    jclass clazz,
    jlong handle,
    jint phase
) {
    (void)env;
    (void)clazz;
    if (phase < 0 || phase > 255) {
        return (jint)SRX_MOBILE_ERR_INVALID_ARG;
    }
    return (jint)srx_mobile_lifecycle((uint64_t)handle, (uint8_t)phase);
}

JNIEXPORT jbyteArray JNICALL
Java_dev_sharbh_app_ffi_SrxMobileBridge_nativeLastError(JNIEnv *env, jclass clazz, jlong handle) {
    (void)clazz;
    uint8_t *out_ptr = NULL;
    size_t out_len = 0;
    int32_t rc = srx_mobile_last_error((uint64_t)handle, &out_ptr, &out_len);
    if (rc != SRX_MOBILE_OK || out_ptr == NULL || out_len == 0) {
        if (out_ptr != NULL) {
            srx_mobile_free_buf(out_ptr, out_len);
        }
        return NULL;
    }
    return copy_and_free(env, out_ptr, out_len);
}
