/* Force a page-aligned TLS template: Android arm64 bionic refuses to start a
 * static executable whose PT_TLS p_align is below 64, and the template address
 * must be a multiple of that alignment.  The variable must be initialised so it
 * lands in .tdata (a zero-initialised object would go to .tbss and leave the
 * template address wherever the linker put the last .tdata byte). */
__thread char cve_tls_align_pad[64] __attribute__((aligned(4096), used)) = { 1 };
