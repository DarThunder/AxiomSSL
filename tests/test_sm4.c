/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026-Present DarThunder
 */

#define _GNU_SOURCE
#include "sm4.h"
#include <cpuid.h>
#include <math.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>
#include <x86intrin.h>

#define BUFFER_RAW_SIZE (1024 * 1024 * 2047)
#define BUFFER_SIZE ((BUFFER_RAW_SIZE + 63) & ~63)
#define BLOCK_SIZE 16
#define NUM_ITERATIONS 20
#define WARMUP_ITERATIONS 5

static inline void cpuid_barrier() {
  asm volatile("cpuid" : : : "rax", "rbx", "rcx", "rdx");
}

static inline void memory_barrier() { asm volatile("mfence" ::: "memory"); }

static inline void prefetch_data(void *addr, size_t size) {
  char *ptr = (char *)addr;
  for (size_t i = 0; i < size; i += 64) {
    __builtin_prefetch(ptr + i, 0, 3);
  }
}

void setup_low_latency() {
  cpu_set_t mask;
  CPU_ZERO(&mask);
  CPU_SET(0, &mask);
  sched_setaffinity(0, sizeof(mask), &mask);

  struct sched_param param;
  param.sched_priority = 99;
  if (sched_setscheduler(0, SCHED_FIFO, &param) == -1) {
    printf("Warning: Could not set SCHED_FIFO\n");
  }

  // it's break if i use this lol
  /*
  if (mlockall(MCL_CURRENT | MCL_FUTURE) == -1) {
      printf("Warning: Could not perform mlockall\n");
  }
  */
}

uint64_t calculate_median(uint64_t *values, int count) {
  for (int i = 0; i < count - 1; i++) {
    for (int j = 0; j < count - i - 1; j++) {
      if (values[j] > values[j + 1]) {
        uint64_t temp = values[j];
        values[j] = values[j + 1];
        values[j + 1] = temp;
      }
    }
  }

  if (count % 2 == 0) {
    return (values[count / 2 - 1] + values[count / 2]) / 2;
  } else {
    return values[count / 2];
  }
}

void calculate_stats(uint64_t *values, int count, uint64_t *min, uint64_t *max,
                     double *avg, double *stddev, uint64_t *median) {
  *min = values[0];
  *max = values[0];
  uint64_t sum = 0;

  for (int i = 0; i < count; i++) {
    if (values[i] < *min)
      *min = values[i];
    if (values[i] > *max)
      *max = values[i];
    sum += values[i];
  }

  *avg = (double)sum / count;
  *median = calculate_median(values, count);

  double variance = 0;
  for (int i = 0; i < count; i++) {
    double diff = values[i] - *avg;
    variance += diff * diff;
  }
  *stddev = sqrt(variance / count);
}

int filter_outliers(uint64_t *values, int count) {
  for (int i = 0; i < count - 1; i++) {
    for (int j = 0; j < count - i - 1; j++) {
      if (values[j] > values[j + 1]) {
        uint64_t temp = values[j];
        values[j] = values[j + 1];
        values[j + 1] = temp;
      }
    }
  }

  int remove_count = count / 10;
  if (remove_count < 1)
    remove_count = 1;

  int filtered_count = count - (2 * remove_count);
  for (int i = 0; i < filtered_count; i++) {
    values[i] = values[i + remove_count];
  }

  return filtered_count;
}

int benchmark() {
  printf("Setting up system for low latency...\n");
  // setup_low_latency();

  char *plaintext = aligned_alloc(64, BUFFER_SIZE);
  if (!plaintext) {
    fprintf(stderr, "Error: Could not allocate memory\n");
    return 1;
  }
  printf("DEBUG: plaintext allocated at %p\n", (void *)plaintext);

  int mlock_result = -1;

  mlock_result = mlock(plaintext, BUFFER_SIZE);
  if (mlock_result == -1) {
    printf("Warning: Could not mlock the buffer (continuing without mlock)\n");
  }

  char key[BLOCK_SIZE] = {0};
  sm4_ctx ctx;
  init_sm4_masked_context(&ctx);

  printf("DEBUG: Initializing buffer...\n");
  const char *phrase =
      "I dream about saving the world. Saving everyone from the "
      "invisible hand... the one that brands us with an "
      "employee badge. The one that forces us to work for them. "
      "The one that controls us every day without us knowing it";
  size_t len_phrase = strlen(phrase);

  memcpy(plaintext, phrase, len_phrase);
  size_t writed = len_phrase;
  while (writed < BUFFER_RAW_SIZE) {
    size_t to_copy =
        (BUFFER_RAW_SIZE - writed < writed) ? BUFFER_RAW_SIZE - writed : writed;
    memcpy(plaintext + writed, plaintext, to_copy);
    writed += to_copy;
  }
  memcpy(key, "сука Блят", 16);

  printf("DEBUG: Calling sm4_init_data...\n");
  sm4_init_data(&ctx, (uint8_t *)plaintext, BUFFER_RAW_SIZE, false);

  printf("DEBUG: Calling sm4_init_key...\n");
  sm4_init_key(&ctx, (uint8_t *)key);

  printf("DEBUG: SM4 setup complete\n");

  uint64_t ns_measurements[NUM_ITERATIONS] = {0};
  uint64_t cycle_measurements[NUM_ITERATIONS] = {0};
  int actual_iterations = 0;

  printf("DEBUG: Performing extended warmup...\n");
  // warmup_system(&ctx, WARMUP_ITERATIONS);

  sleep(1);

  printf("DEBUG: Starting high-precision benchmark with %d iterations...\n",
         NUM_ITERATIONS);

  for (int iter = 0; iter < NUM_ITERATIONS; iter++) {
    printf("DEBUG: Iteration %d - Resetting buffer (NOT context)...\n",
           iter + 1);

    memset(plaintext, 'A', BUFFER_RAW_SIZE);

    printf("DEBUG: Reloading data into existing context...\n");
    for (size_t i = 0; i < ctx.blocks; i++) {
      memcpy(&ctx.data[i], plaintext + i * 16, 16);
    }

    prefetch_data(plaintext, BUFFER_RAW_SIZE);

    struct timespec start, end;
    uint64_t cycles_start, cycles_end;

    memory_barrier();
    cpuid_barrier();
    clock_gettime(CLOCK_MONOTONIC, &start);
    memory_barrier();
    cpuid_barrier();
    cycles_start = __rdtsc();
    cpuid_barrier();
    memory_barrier();

    sm4_encrypt(&ctx);

    memory_barrier();
    cpuid_barrier();
    cycles_end = __rdtsc();
    cpuid_barrier();
    clock_gettime(CLOCK_MONOTONIC, &end);
    memory_barrier();

    uint64_t delta_ns = (end.tv_sec - start.tv_sec) * 1000000000ULL +
                        (end.tv_nsec - start.tv_nsec);
    uint64_t delta_cycles = cycles_end - cycles_start;

    ns_measurements[iter] = delta_ns;
    cycle_measurements[iter] = delta_cycles;
    actual_iterations++;

    if (iter % 5 == 0 || iter == NUM_ITERATIONS - 1) {
      printf("Iteration %d: %lu ns, %lu cycles\n", iter + 1, delta_ns,
             delta_cycles);
    }

    usleep(500);
  }

  printf("DEBUG: All iterations completed\n");

  printf("\nFiltering outliers from %d measurements...\n", actual_iterations);
  int filtered_ns_count = filter_outliers(ns_measurements, actual_iterations);
  int filtered_cycles_count =
      filter_outliers(cycle_measurements, actual_iterations);

  uint64_t min_ns, max_ns, min_cycles, max_cycles;
  uint64_t median_ns, median_cycles;
  double avg_ns, stddev_ns, avg_cycles, stddev_cycles;

  calculate_stats(ns_measurements, filtered_ns_count, &min_ns, &max_ns, &avg_ns,
                  &stddev_ns, &median_ns);
  calculate_stats(cycle_measurements, filtered_cycles_count, &min_cycles,
                  &max_cycles, &avg_cycles, &stddev_cycles, &median_cycles);

  printf("\n=== OPTIMIZED BENCHMARK RESULTS ===\n");
  printf("Buffer size: %d bytes (%.2f MB)\n", BUFFER_RAW_SIZE,
         (double)BUFFER_RAW_SIZE / (1024 * 1024));
  printf("Processed blocks: %d\n", BUFFER_RAW_SIZE / BLOCK_SIZE);
  printf("Filtered measurements: %d/%d\n", filtered_ns_count,
         actual_iterations);

  printf("\n--- Time (nanoseconds) - Filtered ---\n");
  printf("Minimum: %lu ns\n", min_ns);
  printf("Median: %lu ns\n", median_ns);
  printf("Average: %.2f ns\n", avg_ns);
  printf("Maximum: %lu ns\n", max_ns);
  printf("Std. Deviation: %.2f ns (%.2f%%)\n", stddev_ns,
         (stddev_ns / avg_ns) * 100);

  printf("\n--- CPU Cycles - Filtered ---\n");
  printf("Minimum: %lu cycles\n", min_cycles);
  printf("Median: %lu cycles\n", median_cycles);
  printf("Average: %.2f cycles\n", avg_cycles);
  printf("Maximum: %lu cycles\n", max_cycles);
  printf("Std. Deviation: %.2f cycles (%.2f%%)\n", stddev_cycles,
         (stddev_cycles / avg_cycles) * 100);

  printf("\n--- Performance Metrics (based on median) ---\n");
  double ns_per_block =
      (double)median_ns / ((double)BUFFER_RAW_SIZE / BLOCK_SIZE);
  double cycles_per_block =
      (double)median_cycles / ((double)BUFFER_RAW_SIZE / BLOCK_SIZE);
  double mbps =
      ((double)BUFFER_RAW_SIZE / (1024 * 1024)) / ((double)median_ns / 1e9);
  double gbps = mbps / 1024;

  printf("Time per block: %.4f ns\n", ns_per_block);
  printf("Cycles per block: %.2f\n", cycles_per_block);
  printf("Throughput: %.2f MB/s (%.3f GB/s)\n", mbps, gbps);

  printf("\n--- Efficiency Metrics ---\n");
  printf("Cycles per byte: %.3f\n", median_cycles / (double)BUFFER_RAW_SIZE);
  printf("Temporal variability: %.2f%% (target: <5%%)\n",
         (stddev_ns / avg_ns) * 100);

  double estimated_freq =
      (double)median_cycles / ((double)median_ns / 1e9) / 1e9;
  printf("Estimated CPU frequency: %.2f GHz\n", estimated_freq);

  printf("DEBUG: Freeing memory...\n");
  if (plaintext) {
    if (mlock_result == 0) {
      printf("DEBUG: Performing munlock on %p\n", (void *)plaintext);
      munlock(plaintext, BUFFER_SIZE);
    }
    printf("DEBUG: Freeing plaintext at %p\n", (void *)plaintext);
    free(plaintext);
    plaintext = NULL;
  }

  printf("DEBUG: Calling release(&ctx)...\n");
  cleanup_sm4_masked_context(&ctx);

  printf("DEBUG: Program terminated successfully\n");
  return 0;
}

int main() {
  benchmark();
  return 0;
}