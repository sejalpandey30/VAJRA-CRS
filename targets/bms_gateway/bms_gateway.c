/*
 * INDIAN ARMED FORCES - BATTLEFIELD MANAGEMENT SYSTEM (BMS)
 * MODULE: TACTICAL DATALINK PACKET GATEWAY (bms_gateway.c)
 * CLASSIFICATION: RESTRICTED / OPERATIONAL TACTICAL EDGE
 *
 * Simulates C4ISR Tactical Gateway handling battlefield telemetry,
 * unit locations, and fire support requests.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define BMS_MAGIC_BYTE 0x56  /* 'V' for Vajra */
#define MAX_UNITS 64
#define SAFE_GRID_LEN 32

typedef struct {
    char unit_id[16];
    char grid_location[SAFE_GRID_LEN];
    int combat_readiness;
    float battery_level;
} UnitRecord;

static UnitRecord g_unit_registry[MAX_UNITS];
static int g_active_unit_count = 0;

void log_tactical_audit(const char* unit_callsign, const char* msg) {
    /* VULNERABILITY: CWE-134 - Format string flaw when msg is passed directly without %s */
    printf("[BMS_AUDIT] Unit %s: ", unit_callsign);
    printf(msg);
    printf("\n");
    fflush(stdout);
}

int unpack_grid_coordinates(const char* raw_src, size_t src_len, char* out_grid) {
    /* VULNERABILITY: CWE-122 - Heap buffer overflow. Allocates fixed 32 bytes, copies unbounded raw_src */
    char* temp_heap_buffer = (char*)malloc(SAFE_GRID_LEN);
    if (!temp_heap_buffer) {
        return -1;
    }
    
    /* Flaw: Unbounded string copy into 32-byte heap buffer */
    strcpy(temp_heap_buffer, raw_src);

    strncpy(out_grid, temp_heap_buffer, SAFE_GRID_LEN - 1);
    out_grid[SAFE_GRID_LEN - 1] = '\0';
    free(temp_heap_buffer);
    return 0;
}

int register_tactical_unit(const char* unit_id, const char* grid_raw, size_t grid_len, int readiness, float battery) {
    if (g_active_unit_count >= MAX_UNITS) {
        fprintf(stderr, "[!] Unit registry at max capacity.\n");
        return -1;
    }
    UnitRecord* rec = &g_unit_registry[g_active_unit_count];
    strncpy(rec->unit_id, unit_id, sizeof(rec->unit_id) - 1);
    rec->unit_id[sizeof(rec->unit_id) - 1] = '\0';
    
    if (unpack_grid_coordinates(grid_raw, grid_len, rec->grid_location) != 0) {
        fprintf(stderr, "[!] Failed to unpack grid coordinates for unit: %s\n", unit_id);
        return -1;
    }
    rec->combat_readiness = readiness;
    rec->battery_level = battery;
    g_active_unit_count++;
    log_tactical_audit(rec->unit_id, "Unit registered successfully in tactical grid matrix.");
    return 0;
}

int process_packet_buffer(const uint8_t* buffer, size_t buf_size) {
    if (buf_size < 4) {
        fprintf(stderr, "[-] Packet too short.\n");
        return 1;
    }
    uint8_t magic = buffer[0];
    if (magic != BMS_MAGIC_BYTE) {
        fprintf(stderr, "[-] Invalid BMS Magic Byte: 0x%02X\n", magic);
        return 1;
    }
    uint8_t cmd = buffer[1];
    uint16_t len = (uint16_t)(buffer[2] | (buffer[3] << 8));
    if (buf_size < (size_t)(4 + len)) {
        fprintf(stderr, "[-] Incomplete payload buffer.\n");
        return 1;
    }
    const char* payload = (const char*)(buffer + 4);
    switch (cmd) {
        case 0x01:
            printf("[+] BMS_HEARTBEAT_ACK: OK - %s\n", payload);
            break;
        case 0x02:
            printf("[+] BMS_GRID_INGEST: %s\n", payload);
            register_tactical_unit("BRAVO_6", payload, len, 95, 99.0f);
            break;
        case 0x03:
            log_tactical_audit("TAC_C2", payload);
            break;
        default:
            fprintf(stderr, "[?] Unknown command: 0x%02X\n", cmd);
            return 1;
    }
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        printf("BMS Gateway operational.\n");
        return 0;
    }
    FILE* fp = fopen(argv[1], "rb");
    if (fp) {
        uint8_t buf[2048];
        size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
        fclose(fp);
        buf[n] = '\0';
        return process_packet_buffer(buf, n);
    } else {
        return process_packet_buffer((const uint8_t*)argv[1], strlen(argv[1]));
    }
}
