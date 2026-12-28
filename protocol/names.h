#pragma once
#include <ft2build.h>
#include FT_FREETYPE_H
#include "room.h"

static FT_Library library;
static FT_Face faces[2];
static bool font_started;

static bool name_tile(uint16_t tile[16], uint32_t cp) {
    if (!font_started) {
        font_started=true;
        if (R_FAILED(plInitialize(PlServiceType_User))) return false;
        if (FT_Init_FreeType(&library)) { plExit(); return false; }
    }
    if (!library) return false;
    const PlSharedFontType types[]={PlSharedFontType_Standard,PlSharedFontType_KO};
    for (int i=0; i<2; ++i) {
        if (!faces[i]) {
            PlFontData font;
            if (R_FAILED(plGetSharedFontByType(&font,types[i])) ||
                FT_New_Memory_Face(library,font.address,font.size,0,&faces[i])) continue;
            FT_Set_Pixel_Sizes(faces[i],0,15);
        }
        FT_UInt index=FT_Get_Char_Index(faces[i],cp);
        if (!index || FT_Load_Glyph(faces[i],index,FT_LOAD_RENDER)) continue;
        FT_GlyphSlot glyph=faces[i]->glyph;
        FT_Bitmap *b=&glyph->bitmap;
        if (b->pixel_mode!=FT_PIXEL_MODE_GRAY) continue;
        int left=(16-(int)b->width)/2, top=13-glyph->bitmap_top;
        for (unsigned y=0;y<b->rows;y++) {
            int row=top+(int)y;
            if (row<0 || row>=16) continue;
            for (unsigned x=0;x<b->width;x++) {
                int col=left+(int)x;
                if (col>=0 && col<16 && b->buffer[(int)y*b->pitch+x]>=80)
                    tile[row]|=0x8000u>>col;
            }
        }
        return true;
    }
    return false;
}

static void close_name_fonts(void) {
    if (!library) return;
    for (int i=0;i<2;++i) if (faces[i]) FT_Done_Face(faces[i]);
    FT_Done_FreeType(library);
    plExit();
}

// Use private 16x16 console tiles only while the host name is drawn.
// Keep host strings out of report(), which also writes to the SD log.
static void show_name(PrintConsole *con, const RoomFields *room) {
    uint32_t cp[ROOM_NAME_BYTES/2];
    size_t count=host_name(room,cp);
    if (!count) { printf("(unnamed)"); return; }
    for (size_t i=0;i<count;i++) {
        if (cp[i]<127) { putchar((int)cp[i]); continue; }
        uint16_t tile[16]={0};
        if (!name_tile(tile,cp[i])) { putchar('?'); continue; }
        fflush(stdout);
        PrintConsole glyph=*con;
        glyph.font.gfx=tile;
        glyph.renderer->drawChar(&glyph,con->cursorX,con->cursorY,0);
        con->cursorX++;
    }
}
