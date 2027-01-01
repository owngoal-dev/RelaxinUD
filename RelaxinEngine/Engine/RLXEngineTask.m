//
//  RLXEngineTask.m
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXEngineTask.h"

@implementation RLXEngineTask

- (instancetype)initWithStage:(RLXEngineStage)stage name:(NSString *)name context:(RLXEngineRunContext *)context {
    self = [super init];
    if (self) {
        _stage = stage;
        _name = [name copy];
        _context = context;
    }
    return self;
}

- (nullable NSError *)execute {
    [self doesNotRecognizeSelector:_cmd];
    return nil;
}

@end
