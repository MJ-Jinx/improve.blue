//// Naive RFC 8554 HSS/LMS verifier (spike baseline), written for clarity.
//// hss_verify(pk, msg, sig) -> global leaf index, or -1 if invalid.
//// Supported: LMS_SHA256_M32_H5 (5) / H10 (6), LMOTS_SHA256_N32_W4 (3) / W8 (4).

use aiken/builtin

const d_pblc = 0x8080

const d_mesg = 0x8181

const d_leaf = 0x8282

const d_intr = 0x8383

const n = 32

const m = 32

// ---- helpers, as in RFC 8554 section 3.1.3 ----

fn u32str(x: Int) -> ByteArray {
  builtin.integer_to_bytearray(True, 4, x)
}

fn u16str(x: Int) -> ByteArray {
  builtin.integer_to_bytearray(True, 2, x)
}

fn u8str(x: Int) -> ByteArray {
  builtin.integer_to_bytearray(True, 1, x)
}

fn str_to_u32(s: ByteArray) -> Int {
  builtin.bytearray_to_integer(True, s)
}

fn bytes(s: ByteArray, start: Int, len: Int) -> ByteArray {
  builtin.slice_bytearray(start, len, s)
}

fn len(s: ByteArray) -> Int {
  builtin.length_of_bytearray(s)
}

fn cat(a: ByteArray, b: ByteArray) -> ByteArray {
  builtin.append_bytearray(a, b)
}

fn hash(s: ByteArray) -> ByteArray {
  builtin.sha2_256(s)
}

fn pow2(e: Int) -> Int {
  if e == 0 {
    1
  } else {
    2 * pow2(e - 1)
  }
}

/// coef(S, i, w) = (2^w - 1) AND ( byte(S, floor(i * w / 8)) >> (8 - (w * (i % (8 / w)) + w)) )
fn coef(s: ByteArray, i: Int, w: Int) -> Int {
  let byte = builtin.index_bytearray(s, i * w / 8)
  let shift = 8 - ( w * ( i % ( 8 / w ) ) + w )
  byte / pow2(shift) % pow2(w)
}

/// Checksum, Algorithm 2 (section 4.4).
fn cksm(s: ByteArray, w: Int, ls: Int) -> Int {
  cksm_go(s, w, pow2(w) - 1, n * 8 / w, 0, 0) * pow2(ls)
}

fn cksm_go(s: ByteArray, w: Int, max: Int, count: Int, i: Int, sum: Int) -> Int {
  if i == count {
    sum
  } else {
    cksm_go(s, w, max, count, i + 1, sum + max - coef(s, i, w))
  }
}

// ---- parameter tables ----
type OtsParams {
  w: Int,
  p: Int,
  ls: Int,
}

fn ots_params(typecode: Int) -> Option<OtsParams> {
  if typecode == 3 {
    Some(OtsParams { w: 4, p: 67, ls: 4 })
  } else if typecode == 4 {
    Some(OtsParams { w: 8, p: 34, ls: 0 })
  } else {
    None
  }
}

fn lms_height(typecode: Int) -> Option<Int> {
  if typecode == 5 {
    Some(5)
  } else if typecode == 6 {
    Some(10)
  } else {
    None
  }
}

// ---- Algorithm 4b: LM-OTS candidate public key ----
fn ots_candidate(
  sig: ByteArray,
  pubtype: Int,
  i_id: ByteArray,
  q: Int,
  message: ByteArray,
) -> Option<ByteArray> {
  if len(sig) < 4 {
    None
  } else {
    let sigtype = str_to_u32(bytes(sig, 0, 4))
    if sigtype != pubtype {
      None
    } else {
      when ots_params(sigtype) is {
        None -> None
        Some(OtsParams { w, p, ls }) ->
          if len(sig) != 4 + n * ( p + 1 ) {
            None
          } else {
            let c = bytes(sig, 4, n)
            let q_hash =
              hash(cat(i_id, cat(u32str(q), cat(u16str(d_mesg), cat(c, message)))))
            let qc = cat(q_hash, u16str(cksm(q_hash, w, ls)))
            let z = chains(sig, i_id, q, qc, w, p, 0, #"")
            Some(hash(cat(i_id, cat(u32str(q), cat(u16str(d_pblc), z)))))
          }
      }
    }
  }
}

fn chain(i_id: ByteArray, q: Int, i: Int, j: Int, top: Int, tmp: ByteArray) -> ByteArray {
  if j == top {
    tmp
  } else {
    chain(
      i_id,
      q,
      i,
      j + 1,
      top,
      hash(cat(i_id, cat(u32str(q), cat(u16str(i), cat(u8str(j), tmp))))),
    )
  }
}

fn chains(
  sig: ByteArray,
  i_id: ByteArray,
  q: Int,
  qc: ByteArray,
  w: Int,
  p: Int,
  i: Int,
  z: ByteArray,
) -> ByteArray {
  if i == p {
    z
  } else {
    let a = coef(qc, i, w)
    let y_i = bytes(sig, 4 + n + i * n, n)
    chains(
      sig,
      i_id,
      q,
      qc,
      w,
      p,
      i + 1,
      cat(z, chain(i_id, q, i, a, pow2(w) - 1, y_i)),
    )
  }
}

fn climb(
  sig: ByteArray,
  i_id: ByteArray,
  path_start: Int,
  node: Int,
  i: Int,
  tmp: ByteArray,
) -> ByteArray {
  if node > 1 {
    let path_i = bytes(sig, path_start + i * m, m)
    let parent =
      if node % 2 == 1 {
        hash(cat(i_id, cat(u32str(node / 2), cat(u16str(d_intr), cat(path_i, tmp)))))
      } else {
        hash(cat(i_id, cat(u32str(node / 2), cat(u16str(d_intr), cat(tmp, path_i)))))
      }
    climb(sig, i_id, path_start, node / 2, i + 1, parent)
  } else {
    tmp
  }
}

// ---- Algorithm 6a: LMS signature verification; returns q if valid ----
fn lms_verify(message: ByteArray, public_key: ByteArray, sig: ByteArray) -> Option<Int> {
  if len(public_key) != 24 + m {
    None
  } else {
    let pubtype = str_to_u32(bytes(public_key, 0, 4))
    let otspubtype = str_to_u32(bytes(public_key, 4, 4))
    let i_id = bytes(public_key, 8, 16)
    let t1 = bytes(public_key, 24, m)
    when (lms_height(pubtype), ots_params(otspubtype)) is {
      (Some(h), Some(OtsParams { p, .. })) ->
        if len(sig) < 8 {
          None
        } else {
          let q = str_to_u32(bytes(sig, 0, 4))
          let otssigtype = str_to_u32(bytes(sig, 4, 4))
          if otssigtype != otspubtype {
            None
          } else if len(sig) < 12 + n * ( p + 1 ) {
            None
          } else {
            let lmots_signature = bytes(sig, 4, 4 + n * ( p + 1 ))
            let sigtype = str_to_u32(bytes(sig, 8 + n * ( p + 1 ), 4))
            if sigtype != pubtype {
              None
            } else if q >= pow2(h) || len(sig) != 12 + n * ( p + 1 ) + m * h {
              None
            } else {
              let path_start = 12 + n * ( p + 1 )
              when
                ots_candidate(lmots_signature, otspubtype, i_id, q, message)
              is {
                None -> None
                Some(kc) -> {
                  let node_num = pow2(h) + q
                  let leaf =
                    hash(cat(i_id, cat(u32str(node_num), cat(u16str(d_leaf), kc))))
                  let tc = climb(sig, i_id, path_start, node_num, 0, leaf)
                  if tc == t1 {
                    Some(q)
                  } else {
                    None
                  }
                }
              }
            }
          }
        }
      _ -> None
    }
  }
}

/// Length of the LMS signature starting at `off` in `sig`, or None.
fn lms_sig_len(sig: ByteArray, off: Int) -> Option<Int> {
  if len(sig) < off + 8 {
    None
  } else {
    when ots_params(str_to_u32(bytes(sig, off + 4, 4))) is {
      None -> None
      Some(OtsParams { p, .. }) ->
        if len(sig) < off + 12 + n * ( p + 1 ) {
          None
        } else {
          when lms_height(str_to_u32(bytes(sig, off + 8 + n * ( p + 1 ), 4))) is {
            None -> None
            Some(h) -> Some(12 + n * ( p + 1 ) + m * h)
          }
        }
    }
  }
}

// ---- HSS signature verification (section 6.3); returns global leaf index or -1 ----
pub fn hss_verify(pk: ByteArray, msg: ByteArray, sig: ByteArray) -> Int {
  if len(pk) < 4 || len(sig) < 4 {
    -1
  } else {
    let levels = str_to_u32(bytes(pk, 0, 4))
    let nspk = str_to_u32(bytes(sig, 0, 4))
    if nspk + 1 != levels {
      -1
    } else {
      // walk the signed public keys, verifying each with the key above it
      walk(pk_rest(pk), msg, sig, nspk, 0, 4, 0)
    }
  }
}

fn pk_rest(pk: ByteArray) -> ByteArray {
  bytes(pk, 4, len(pk) - 4)
}

fn walk(
  key: ByteArray,
  msg: ByteArray,
  sig: ByteArray,
  nspk: Int,
  level: Int,
  off: Int,
  idx: Int,
) -> Int {
  if level == nspk {
    when lms_verify(msg, key, bytes(sig, off, len(sig) - off)) is {
      Some(q) -> idx + q
      None -> -1
    }
  } else {
    when lms_sig_len(sig, off) is {
      None -> -1
      Some(sl) -> {
        let lsig = bytes(sig, off, sl)
        let child = bytes(sig, off + sl, 24 + m)
        if len(child) != 24 + m {
          -1
        } else {
          when lms_verify(child, key, lsig) is {
            None -> -1
            Some(q) ->
              when lms_height(str_to_u32(bytes(child, 0, 4))) is {
                None -> -1
                Some(hc) ->
                  walk(
                    child,
                    msg,
                    sig,
                    nspk,
                    level + 1,
                    off + sl + 24 + m,
                    ( idx + q ) * pow2(hc),
                  )
              }
          }
        }
      }
    }
  }
}
