/* Detached OpenPGP verifier for the separately pinned, attested RNP library.
 * No secret keys, key discovery, or trust-on-first-use. */
#include <rnp/rnp.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#define CHECK(x) do { rnp_result_t rc=(x); if(rc) {fprintf(stderr,"%s: 0x%x\n", #x,rc); return 1;} } while(0)
int main(int argc,char **argv) {
    if(argc!=6) { fprintf(stderr,"usage: verifier KEY FINGERPRINT DATA SIGNATURE classic|pq\n"); return 2; }
    rnp_ffi_t ffi=NULL; rnp_input_t keys=NULL, data=NULL, sig=NULL;
    rnp_op_verify_t op=NULL;
    CHECK(rnp_ffi_create(&ffi,"GPG","GPG"));
    CHECK(rnp_input_from_path(&keys,argv[1]));
    CHECK(rnp_load_keys(ffi,"GPG",keys,RNP_LOAD_SAVE_PUBLIC_KEYS));
    CHECK(rnp_input_from_path(&data,argv[3]));
    CHECK(rnp_input_from_path(&sig,argv[4]));
    CHECK(rnp_op_verify_detached_create(&op,ffi,data,sig));
    CHECK(rnp_op_verify_set_flags(op,RNP_VERIFY_REQUIRE_ALL_SIGS));
    CHECK(rnp_op_verify_execute(op));
    size_t n=0; CHECK(rnp_op_verify_get_signature_count(op,&n));
    if(!n) return 1;
    for(size_t i=0;i<n;i++){
        rnp_op_verify_signature_t vs=NULL; rnp_key_handle_t k=NULL;
        rnp_signature_handle_t sh=NULL; char *fpr=NULL,*primary=NULL,*alg=NULL,*hash=NULL;
        bool is_primary=false;
        CHECK(rnp_op_verify_get_signature_at(op,i,&vs));
        CHECK(rnp_op_verify_signature_get_status(vs));
        CHECK(rnp_op_verify_signature_get_key(vs,&k));
        CHECK(rnp_key_get_fprint(k,&fpr));
        CHECK(rnp_key_is_primary(k,&is_primary));
        if(!is_primary) CHECK(rnp_key_get_primary_fprint(k,&primary));
        if(strcasecmp(is_primary?fpr:(primary?primary:""),argv[2])) return 1;
        CHECK(rnp_op_verify_signature_get_handle(vs,&sh));
        CHECK(rnp_signature_get_alg(sh,&alg));
        CHECK(rnp_op_verify_signature_get_hash(vs,&hash));
        if(strcmp(hash,"SHA256") && strcmp(hash,"SHA384") && strcmp(hash,"SHA512") &&
           strcmp(hash,"SHA3-256") && strcmp(hash,"SHA3-512")) { fprintf(stderr,"Unexpected hash: %s\n",hash); return 1; }
        if(!strcmp(argv[5],"pq")) {
            if(!strstr(alg,"ML-DSA") && !strstr(alg,"SLH-DSA")) {fprintf(stderr,"Unexpected PQ algorithm: %s\n",alg);return 1;}
        } else if(!strcmp(argv[5],"classic")) {
            if(strcmp(alg,"RSA") && strcmp(alg,"ECDSA") && strcmp(alg,"EDDSA") && strcmp(alg,"ED25519") && strcmp(alg,"ED448")) {fprintf(stderr,"Unexpected classical algorithm: %s\n",alg);return 1;}
        } else return 2;
        printf("VALID %s %s %s %s\n",is_primary?fpr:primary,fpr,alg,hash);
        rnp_buffer_destroy(fpr);rnp_buffer_destroy(primary);rnp_buffer_destroy(alg);rnp_buffer_destroy(hash);
        rnp_signature_handle_destroy(sh);rnp_key_handle_destroy(k);
    }
    rnp_op_verify_destroy(op);rnp_input_destroy(sig);rnp_input_destroy(data);rnp_input_destroy(keys);rnp_ffi_destroy(ffi);
    return 0;
}
