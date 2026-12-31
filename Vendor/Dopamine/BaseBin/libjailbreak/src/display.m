#include "display.h"
#include "log.h"

#import <CoreGraphics/CoreGraphics.h>
#import <Foundation/Foundation.h>
#import <IOMobileFramebuffer/IOMobileFramebuffer.h>
#import <IOSurface/IOSurfaceRef.h>
#import <ImageIO/ImageIO.h>
#import <dlfcn.h>
#import <errno.h>

#define RADIANS(degrees) ( degrees * M_PI / 180 )

CFTypeRef MGCopyAnswer(CFStringRef str);

struct drawctx {
    void *base;
    IOMobileFramebufferDisplaySize size;
    int bytesPerRow;
    IOMobileFramebufferRef framebuffer;
    IOSurfaceRef surface;
};

static void drawctx_clear(struct drawctx *context) {
    if (!context)
        return;
    if (context->surface) {
        CFRelease(context->surface);
    }
    memset(context, 0, sizeof(*context));
}

static int drawctx_update(struct drawctx *context) {
    if (!context || !context->framebuffer || !context->surface)
        return -1;

    int token;
    int beginStatus = IOMobileFramebufferSwapBegin(context->framebuffer, &token);
    int layerStatus = IOMobileFramebufferSwapSetLayer(context->framebuffer,
                                                      0,
                                                      context->surface,
                                                      (CGRect){{0, 0}, {context->size.width, context->size.height}},
                                                      (CGRect){{0, 0}, {context->size.width, context->size.height}},
                                                      0);
    int endStatus = IOMobileFramebufferSwapEnd(context->framebuffer);
    if (beginStatus || layerStatus || endStatus)
        JBLogDebug("display swap begin=%d layer=%d end=%d size=%.0fx%.0f",
                   beginStatus,
                   layerStatus,
                   endStatus,
                   context->size.width,
                   context->size.height);
    return beginStatus ?: layerStatus ?: endStatus;
}

static IOMobileFramebufferReturn find_target_display(IOMobileFramebufferRef *pointer) {
    if (!pointer)
        return -1;

    IOMobileFramebufferReturn r = IOMobileFramebufferGetMainDisplay(pointer);
    if (r != 0) {
        r = IOMobileFramebufferGetSecondaryDisplay(pointer);
    }

    return r;
}

static CGSize find_display_size(void) {
    CGSize displaySize = CGSizeMake(0, 0);

    IOMobileFramebufferRef targetDisplay;
    IOMobileFramebufferReturn r = find_target_display(&targetDisplay);
    if (r == 0) {
        IOMobileFramebufferGetDisplaySize(targetDisplay, &displaySize);
    } else {
        // If we aren't entitled to get the display info from IOMobileFramebuffer, get it from GraphicsServices instead
        static CGSize (*__GSMainScreenPixelSize)(void) = NULL;
        if (!__GSMainScreenPixelSize) {
            // clang-format off
            void *graphicsServiceHandle =
                dlopen("/System/Library/PrivateFrameworks/GraphicsServices.framework/GraphicsServices", RTLD_NOW);
            // clang-format on
            __GSMainScreenPixelSize = dlsym(graphicsServiceHandle, "GSMainScreenPixelSize");
        }

        if (__GSMainScreenPixelSize) {
            displaySize = __GSMainScreenPixelSize();
        }
    }

    return displaySize;
}

static IOSurfaceRef create_iosurface_for_display(IOMobileFramebufferDisplaySize size, uint32_t cacheMode) {
    size_t bytesPerRow = IOSurfaceAlignProperty(kIOSurfaceBytesPerRow, 4 * size.width);

    NSDictionary *properties = @{
        (__bridge id)kIOSurfaceWidth : @(size.width),
        (__bridge id)kIOSurfaceHeight : @(size.height),
        (__bridge id)kIOSurfacePixelFormat : @0x42475241, // 'ARGB'
        (__bridge id)kIOSurfaceBytesPerRow : @(bytesPerRow),
        (__bridge id)kIOSurfaceCacheMode : @(cacheMode),
    };

    return IOSurfaceCreate((__bridge CFDictionaryRef)properties);
}

static int drawctx_init_internal(struct drawctx *context, bool useDCPFlags) {
    if (!context)
        return EINVAL;

    int r = find_target_display(&context->framebuffer);
    const char *phase = "display";
    if (r)
        goto fail;
    phase = "dimensions";
    context->size = find_display_size();
    if (context->size.width == 0 || context->size.height == 0) {
        r = -1;
        goto fail;
    }

    phase = "surface";
    context->surface = create_iosurface_for_display(context->size,
                                                    useDCPFlags ? kIOMapWriteCombineCache | kIOMapInhibitCache
                                                            | kIOMapWriteThruCache | kIOMapCopybackCache
                                                                : kIOMapWriteCombineCache);
    if (!context->surface) {
        r = -1;
        goto fail;
    }

    phase = "surface-lock";
    if (IOSurfaceLock(context->surface, 0, 0) != KERN_SUCCESS) {
        r = -1;
        goto fail;
    }
    phase = "surface-buffer";
    context->base = IOSurfaceGetBaseAddress(context->surface);
    context->bytesPerRow = IOSurfaceGetBytesPerRow(context->surface);
    IOSurfaceUnlock(context->surface, 0, 0);
    if (!context->base || context->bytesPerRow <= 0) {
        r = -1;
        goto fail;
    }

    phase = "initial-swap";
    kern_return_t kr = drawctx_update(context);
    if (kr != KERN_SUCCESS) {
        r = kr == kIOReturnBadMedia ? kIOReturnBadMedia : -1;
        goto fail;
    }
    JBLogDebug("display created size=%.0fx%.0f bytes-per-row=%d dcp-flags=%d",
               context->size.width,
               context->size.height,
               context->bytesPerRow,
               useDCPFlags);
    return 0;

fail:
    JBLogDebug("display create phase=%s status=%d dcp-flags=%d", phase, r, useDCPFlags);
    drawctx_clear(context);
    return r;
}

int drawctx_create(struct drawctx **contextOut) {
    if (!contextOut)
        return EINVAL;
    *contextOut = NULL;

    struct drawctx *context = calloc(1, sizeof(*context));
    if (!context)
        return ENOMEM;

    int r = drawctx_init_internal(context, false);
    if (r == kIOReturnBadMedia) {
        r = drawctx_init_internal(context, true);
    }
    if (r != 0) {
        drawctx_free(context);
        return r;
    }

    *contextOut = context;
    return 0;
}

void drawctx_free(struct drawctx *context) {
    if (!context)
        return;
    drawctx_clear(context);
    free(context);
}

static int render_image_to_buffer(CGImageRef cgImage,
                                  IOMobileFramebufferDisplaySize size,
                                  CGFloat rotation,
                                  void **bufOut,
                                  size_t *bufSizeOut) {
    size_t bytesPerRow = IOSurfaceAlignProperty(kIOSurfaceBytesPerRow, 4 * size.width);

    int retval = -1;
    CGContextRef context = NULL;
    CGColorSpaceRef rgbColorSpace = NULL;
    char *tmpBuf = NULL;
    size_t bufSize = size.height * bytesPerRow;

    rgbColorSpace = CGColorSpaceCreateDeviceRGB();
    if (!rgbColorSpace)
        goto finish;

    tmpBuf = malloc(bufSize);
    if (!tmpBuf)
        goto finish;
    memset(tmpBuf, 0, bufSize);

    context = CGBitmapContextCreate(tmpBuf,
                                    size.width,
                                    size.height,
                                    8,
                                    bytesPerRow,
                                    rgbColorSpace,
                                    kCGImageAlphaPremultipliedFirst | kCGImageByteOrder32Little);
    if (!context)
        goto finish;

    CGFloat imageWidth = CGImageGetWidth(cgImage);
    CGFloat imageHeight = CGImageGetHeight(cgImage);

    CGFloat radians = RADIANS(rotation);
    CGFloat cosTheta = fabs(cos(radians));
    CGFloat sinTheta = fabs(sin(radians));

    CGFloat rotatedWidth = imageWidth * cosTheta + imageHeight * sinTheta;
    CGFloat rotatedHeight = imageWidth * sinTheta + imageHeight * cosTheta;

    CGFloat scale = MAX(size.width / rotatedWidth, size.height / rotatedHeight);
    JBLogDebug("display image source=%.0fx%.0f target=%.0fx%.0f rotation=%.0f scale=%g",
               imageWidth,
               imageHeight,
               size.width,
               size.height,
               rotation,
               scale);

    CGContextTranslateCTM(context, size.width * 0.5, size.height * 0.5);
    CGContextRotateCTM(context, radians);
    CGContextScaleCTM(context, scale, scale);

    CGRect imageRect = CGRectMake(-imageWidth * 0.5, -imageHeight * 0.5, imageWidth, imageHeight);

    CGContextDrawImage(context, imageRect, cgImage);

    *bufOut = tmpBuf;
    *bufSizeOut = bufSize;
    tmpBuf = NULL;
    retval = 0;

finish:
    if (context)
        CGContextRelease(context);
    if (rgbColorSpace)
        CGColorSpaceRelease(rgbColorSpace);
    if (tmpBuf)
        free(tmpBuf);

    return retval;
}

static BOOL is_ipad(void) {
    CFStringRef deviceClass = MGCopyAnswer(CFSTR("DeviceClass"));
    if (!deviceClass)
        return NO;
    BOOL result = CFStringCompare(deviceClass, CFSTR("iPad"), 0) == kCFCompareEqualTo;
    CFRelease(deviceClass);
    return result;
}

static CGFloat get_main_screen_rotation(void) {
    if (is_ipad()) {
        CFNumberRef mainScreenOrientationNum = MGCopyAnswer(CFSTR("main-screen-orientation"));
        if (mainScreenOrientationNum) {
            unsigned long long mainScreenOrientation = [(
                __bridge NSNumber *)mainScreenOrientationNum unsignedLongLongValue];
            if (mainScreenOrientation == 0) { // iPads that have a non landscape base orientation...
                CFNumberRef displayBootRotationNum = MGCopyAnswer(CFSTR("DisplayBootRotation"));
                unsigned long long displayBootRotation = [(__bridge NSNumber *)displayBootRotationNum
                    unsignedLongLongValue]; // ...need to take the displayBootRotation as the image rotation

                switch (displayBootRotation) {
                    case 0:
                        return 0;
                    case 90:
                        return 270;
                    case 180:
                        return 180;
                    case 270:
                        return 90;
                }
            } else { // iPads that DO have a lanscape base orientation...
                CFNumberRef displayBootRotationNum = MGCopyAnswer(CFSTR("DisplayBootRotation"));
                unsigned long long displayBootRotation = [(
                    __bridge NSNumber *)displayBootRotationNum unsignedLongLongValue];
                switch (displayBootRotation) {
                    case 0:
                        return 90;
                    case 90:
                        return 0;
                    case 180:
                        return 270;
                    case 270:
                        return 180;
                }
            }
        }
    }

    return 0;
}

static CGImageRef load_image(const char *image_path) {
    CFURLRef imageURL = NULL;
    CGImageSourceRef cgImageSource = NULL;
    CGImageRef cgImage = NULL;
    CFStringRef bootImageCfString = NULL;

    bootImageCfString = CFStringCreateWithCString(kCFAllocatorDefault, image_path, kCFStringEncodingUTF8);
    if (!bootImageCfString)
        goto finish;
    imageURL = CFURLCreateWithFileSystemPath(kCFAllocatorDefault, bootImageCfString, kCFURLPOSIXPathStyle, false);
    if (!imageURL)
        goto finish;
    cgImageSource = CGImageSourceCreateWithURL(imageURL, NULL);
    if (!cgImageSource)
        goto finish;
    cgImage = CGImageSourceCreateImageAtIndex(cgImageSource, 0, NULL);
    if (!cgImage)
        goto finish;

finish:
    if (bootImageCfString)
        CFRelease(bootImageCfString);
    if (imageURL)
        CFRelease(imageURL);
    if (cgImageSource)
        CFRelease(cgImageSource);

    return cgImage;
}

static int drawctx_draw_raw(struct drawctx *context, const void *rawBuffer, size_t rawBufferSize) {
    if (!context || !context->base || !rawBuffer)
        return EINVAL;

    size_t displayBufferSize = context->size.height * context->bytesPerRow;
    if (rawBufferSize != displayBufferSize) {
        return -1;
    }
    memcpy(context->base, rawBuffer, rawBufferSize);
    return drawctx_update(context);
}

int drawctx_draw_image_path(struct drawctx *context, const char *imagePath) {
    if (!context || !imagePath)
        return EINVAL;

    CGImageRef cgImage = load_image(imagePath);
    if (!cgImage)
        return -1;

    void *buffer = NULL;
    size_t bufferSize = 0;
    int status = render_image_to_buffer(cgImage, context->size, get_main_screen_rotation(), &buffer, &bufferSize);
    CGImageRelease(cgImage);
    if (status == 0)
        status = drawctx_draw_raw(context, buffer, bufferSize);
    free(buffer);
    return status;
}
