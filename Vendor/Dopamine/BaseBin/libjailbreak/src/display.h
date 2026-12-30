#ifndef LJB_DISPLAY_H
#define LJB_DISPLAY_H

struct drawctx;

int drawctx_create(struct drawctx **contextOut);
void drawctx_free(struct drawctx *context);
int drawctx_draw_image_path(struct drawctx *context, const char *imagePath);

#endif
