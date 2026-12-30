//
//  RLXKernelOffsetTable.m
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXKernelOffsetTable.h"

@implementation RLXKernelOffsetProfile

@end

@implementation RLXKernelOffsetTable

- (instancetype)initWithResourceBundle:(NSBundle *)resourceBundle {
    return [super init];
}

- (nullable RLXKernelOffsetProfile *)profileForDeviceIdentifier:(NSString *)deviceIdentifier
                                                        osBuild:(NSString *)osBuild {
    return nil;
}

- (NSUInteger)coverageCount {
    return 0;
}

- (nullable NSString *)generatedAt {
    return nil;
}

@end
