#include <jni.h>
#include "core.h"
#define FN(method) Java_dev_porthub_mobile_Core_##method
JNIEXPORT jstring JNICALL FN(command)(JNIEnv *e,jobject self,jstring op,jstring data){
    const char *a=(*e)->GetStringUTFChars(e,op,NULL);
    if(!a)return NULL;
    const char *b=(*e)->GetStringUTFChars(e,data,NULL);
    char *r=b?ph_command(a,b):NULL;
    if(b)(*e)->ReleaseStringUTFChars(e,data,b);
    (*e)->ReleaseStringUTFChars(e,op,a);
    if(!r)return NULL;
    jstring result=(*e)->NewStringUTF(e,r);
    ph_free(r);
    return result;
}
JNIEXPORT void JNICALL FN(send)(JNIEnv *e,jobject self,jbyteArray buffer,jint n){
    uint8_t packet[1380];
    if(n<20||n>1380||n>(*e)->GetArrayLength(e,buffer))return;
    (*e)->GetByteArrayRegion(e,buffer,0,n,(jbyte*)packet);
    ph_send(packet,n);
}
JNIEXPORT jint JNICALL FN(receive)(JNIEnv *e,jobject self,jbyteArray buffer){
    uint8_t packet[1380];
    if((*e)->GetArrayLength(e,buffer)<1380)return 0;
    size_t n=ph_recv(packet,sizeof packet);
    if(n)(*e)->SetByteArrayRegion(e,buffer,0,n,(jbyte*)packet);
    return (jint)n;
}
