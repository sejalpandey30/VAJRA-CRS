/*
 * INDIAN ARMED FORCES - AIR DEFENCE RADAR TELEMETRY CONTROLLER
 * MODULE: RADAR TRACK FUSION & IFF DECODER (radar_telemetry.c)
 * CLASSIFICATION: SECRET / AIR DEFENCE INTERCEPT FABRIC
 *
 * Real-time processing of high-speed radar target azimuth, elevation,
 * Doppler velocity, and Identification Friend or Foe (IFF) transponder codes.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <math.h>

#define RADAR_MAGIC 0x52  /* 'R' for Radar */
#define MAX_TRACKS 32

typedef struct {
    uint32_t track_id;
    float azimuth_deg;
    float elevation_deg;
    float range_km;
    char iff_code[16];
    int threat_level;
} RadarTrack;

static RadarTrack g_active_tracks[MAX_TRACKS];
static int g_track_count = 0;

/* VULNERABILITY: Stack Buffer Overflow (CWE-120) */
int parse_iff_transponder(const char* iff_raw_str, char* out_clean_iff) {
    /* Stack buffer of 16 bytes */
    char local_iff_buf[16];
    
    /* VULNERABLE: Unbounded strcpy into 16-byte stack frame */
    strcpy(local_iff_buf, iff_raw_str);
    
    strncpy(out_clean_iff, local_iff_buf, 15);
    out_clean_iff[15] = '\0';
    return 0;
}

int calculate_intercept_vector(float az, float el, float range, float* out_vector) {
    if (range <= 0.0f) return -1;
    out_vector[0] = range * cos(el * 3.14159f / 180.0f) * sin(az * 3.14159f / 180.0f);
    out_vector[1] = range * cos(el * 3.14159f / 180.0f) * cos(az * 3.14159f / 180.0f);
    out_vector[2] = range * sin(el * 3.14159f / 180.0f);
    return 0;
}

int ingest_radar_track(uint32_t tid, float az, float el, float range, const char* iff_str) {
    if (g_track_count >= MAX_TRACKS) {
        return -1;
    }
    RadarTrack* t = &g_active_tracks[g_track_count];
    t->track_id = tid;
    t->azimuth_deg = az;
    t->elevation_deg = el;
    t->range_km = range;
    
    if (parse_iff_transponder(iff_str, t->iff_code) != 0) {
        return -1;
    }
    
    float vec[3];
    calculate_intercept_vector(az, el, range, vec);
    
    if (strncmp(t->iff_code, "FRIEND", 6) == 0) {
        t->threat_level = 0;
        printf("[+] RADAR TRACK %u: FRIENDLY (IFF=%s, RNG=%.1fkm)\n", tid, t->iff_code, range);
    } else {
        t->threat_level = 9;
        printf("[!] RADAR TRACK %u: HOSTILE / UNKNOWN (IFF=%s, RNG=%.1fkm) VECTOR=[%.1f, %.1f, %.1f]\n", 
               tid, t->iff_code, range, vec[0], vec[1], vec[2]);
    }
    
    g_track_count++;
    return 0;
}

int process_radar_frame(const uint8_t* frame_buf, size_t frame_len) {
    if (frame_len < 8) return 1;
    if (frame_buf[0] != RADAR_MAGIC) {
        fprintf(stderr, "[-] Invalid Radar Magic Byte\n");
        return 1;
    }
    
    uint32_t tid = (uint32_t)(frame_buf[1] | (frame_buf[2] << 8));
    float az = (float)frame_buf[3];
    float el = (float)frame_buf[4];
    float range = (float)(frame_buf[5] * 2.0f);
    const char* iff_data = (const char*)(frame_buf + 6);
    
    return ingest_radar_track(tid, az, el, range, iff_data);
}

int main(int argc, char** argv) {
    if (argc < 2) {
        printf("Air Defence Radar Controller Active\n");
        return 0;
    }
    FILE* fp = fopen(argv[1], "rb");
    if (fp) {
        uint8_t buf[1024];
        size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
        fclose(fp);
        buf[n] = '\0';
        return process_radar_frame(buf, n);
    } else {
        return process_radar_frame((const uint8_t*)argv[1], strlen(argv[1]));
    }
}
