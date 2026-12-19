/*
 * wh3_fr.h -- Wirehair V3 "Four Russians" binary matrix application to
 * block data. Port of Rust src/wirehair3/fr.rs. Inputs are taken in groups
 * of 4; each group gets a 16-entry table of its combinations, and each
 * output gathers one table entry per group with a multi-source XOR.
 */
#ifndef STP_WH3_FR_H
#define STP_WH3_FR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "wh3_kernels.h"

/* Groups whose tables are held at once. */
#define WH3_FR_BATCH_GROUPS 6u

/* Scratch for wh3_fr_apply (Rust Fr4): BATCH_GROUPS * 16 blocks of sb
 * bytes, grown on demand. Zero-initialize; free with wh3_fr4_free. */
typedef struct {
    uint8_t *tab;
    size_t cap; /* bytes allocated */
} wh3_fr4;

void wh3_fr4_free(wh3_fr4 *fr);

/* apply: for each output row r (< 128) sets outs[r*sb .. (r+1)*sb) to the
 * XOR of the inputs i (blocks of sb bytes, sb a multiple of 64) whose
 * masks[i] has bit r. Outputs with no input are zeroed when they are in
 * zero_mask and left alone otherwise. outs_len is the byte length of outs
 * (Rust outs.len()). Returns false only if the scratch could not be
 * allocated (sb != 64), in which case outs is untouched. */
bool wh3_fr_apply(const wh3_kernel_table *k, size_t sb, uint8_t *outs, size_t outs_len, const uint8_t *const *ins, const wh3_m128 *masks, size_t nins, wh3_m128 zero_mask, wh3_fr4 *fr);

#endif
