#define _POSIX_C_SOURCE 200809L
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Benign self-observation. No input, external process, or device I/O. */
__attribute__((noinline)) static int thermal_guard(int sensor) {
    return sensor >= 75;
}

__attribute__((noinline)) static int insulation_guard(int sensor) {
    return sensor < 50;
}

static int print_own_code_mapping(uintptr_t probe) {
    FILE *maps = fopen("/proc/self/maps", "r");
    if (maps == NULL) {
        return 0;
    }
    char *line = NULL;
    size_t length = 0;
    int found = 0;
    while (getline(&line, &length, maps) >= 0) {
        uintptr_t start;
        uintptr_t end;
        uint64_t offset;
        char rights[5];
        int count = sscanf(line, "%" SCNxPTR "-%" SCNxPTR " %4s %" SCNx64,
                           &start, &end, rights, &offset);
        if (count == 4 && strchr(rights, 'x') != NULL && start <= probe && probe < end) {
            printf("M 10 %" PRIxPTR " %" PRIxPTR " %" PRIx64 "\n", start, end, offset);
            found = 1;
            break;
        }
    }
    free(line);
    fclose(maps);
    return found;
}

int main(void) {
    const uintptr_t thermal_pc = (uintptr_t)&thermal_guard;
    const uintptr_t insulation_pc = (uintptr_t)&insulation_guard;
    printf("P %jd\n", (intmax_t)getpid());
    if (!print_own_code_mapping(thermal_pc)) {
        return 2;
    }
    if (!thermal_guard(76) || !thermal_guard(81) || thermal_guard(59)) {
        return 3;
    }
    printf("S 20 %" PRIxPTR " 1\n", thermal_pc);
    printf("S 25 %" PRIxPTR " 1\n", thermal_pc);
    puts("T 30 1");
    puts("R 42 4");
    if (insulation_guard(71)) {
        return 4;
    }
    printf("S 50 %" PRIxPTR " 3\n", insulation_pc);
    puts("T 53 2");
    puts("R 57 4");
    puts("R 60 7");
    return ferror(stdout) ? 5 : 0;
}
