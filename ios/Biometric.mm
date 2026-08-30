#import "Biometric.h"

#if __has_include("Biometric/Biometric-Swift.h")
#import "Biometric/Biometric-Swift.h"
#else
#import "Biometric-Swift.h"
#endif

/**
 * Thin shim between TurboModule codegen (C++ interop, which Swift cannot
 * implement directly) and the Swift implementation in BiometricImpl.
 * No logic lives here — it only unpacks codegen structs into dictionaries
 * and forwards.
 */
@implementation Biometric {
  BiometricImpl *_impl;
}

- (instancetype)init {
  if (self = [super init]) {
    _impl = [BiometricImpl new];
  }
  return self;
}

static void PutIfPresent(NSMutableDictionary *dict, NSString *key, NSString *_Nullable value) {
  if (value != nil) {
    dict[key] = value;
  }
}

- (void)getBiometrics:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject {
  [_impl getBiometrics:resolve];
}

- (void)authenticate:(JS::NativeBiometric::NativeAuthenticateOptions &)options
             resolve:(RCTPromiseResolveBlock)resolve
              reject:(RCTPromiseRejectBlock)reject {
  NSMutableDictionary *dict = [NSMutableDictionary new];
  dict[@"title"] = options.title();
  PutIfPresent(dict, @"subtitle", options.subtitle());
  PutIfPresent(dict, @"description", options.description());
  PutIfPresent(dict, @"cancelLabel", options.cancelLabel());
  dict[@"allowDeviceCredential"] = @(options.allowDeviceCredential());
  dict[@"securityLevel"] = options.securityLevel();
  dict[@"confirmationRequired"] = @(options.confirmationRequired());
  [_impl authenticate:dict resolve:resolve];
}

- (void)createSigningKey:(JS::NativeBiometric::NativeCreateKeyOptions &)options
                 resolve:(RCTPromiseResolveBlock)resolve
                  reject:(RCTPromiseRejectBlock)reject {
  NSDictionary *dict = @{
    @"alias" : options.alias(),
    @"algorithm" : options.algorithm(),
    @"accessControl" : options.accessControl(),
    @"strongBox" : options.strongBox(),
  };
  [_impl createSigningKey:dict
                  resolve:resolve
                   reject:^(NSString *code, NSString *message) {
                     reject(code, message, nil);
                   }];
}

- (void)getPublicKey:(NSString *)alias
             resolve:(RCTPromiseResolveBlock)resolve
              reject:(RCTPromiseRejectBlock)reject {
  [_impl getPublicKey:alias
              resolve:resolve
               reject:^(NSString *code, NSString *message) {
                 reject(code, message, nil);
               }];
}

- (void)hasSigningKey:(NSString *)alias
              resolve:(RCTPromiseResolveBlock)resolve
               reject:(RCTPromiseRejectBlock)reject {
  [_impl hasSigningKey:alias resolve:resolve];
}

- (void)deleteSigningKey:(NSString *)alias
                 resolve:(RCTPromiseResolveBlock)resolve
                  reject:(RCTPromiseRejectBlock)reject {
  [_impl deleteSigningKey:alias
                  resolve:resolve
                   reject:^(NSString *code, NSString *message) {
                     reject(code, message, nil);
                   }];
}

- (void)sign:(JS::NativeBiometric::NativeSignOptions &)options
     resolve:(RCTPromiseResolveBlock)resolve
      reject:(RCTPromiseRejectBlock)reject {
  NSMutableDictionary *dict = [NSMutableDictionary new];
  dict[@"alias"] = options.alias();
  dict[@"payload"] = options.payload();
  dict[@"payloadEncoding"] = options.payloadEncoding();
  dict[@"title"] = options.title();
  PutIfPresent(dict, @"subtitle", options.subtitle());
  PutIfPresent(dict, @"cancelLabel", options.cancelLabel());
  dict[@"allowDeviceCredential"] = @(options.allowDeviceCredential());
  [_impl sign:dict resolve:resolve];
}

- (std::shared_ptr<facebook::react::TurboModule>)getTurboModule:
    (const facebook::react::ObjCTurboModule::InitParams &)params {
  return std::make_shared<facebook::react::NativeBiometricSpecJSI>(params);
}

+ (NSString *)moduleName {
  return @"Biometric";
}

@end
