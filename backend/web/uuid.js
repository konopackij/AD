(function (root) {
  root.zenitHealthUuidV4 = function () {
    var source = root.crypto;
    if (!source || typeof source.getRandomValues !== 'function') {
      throw new Error('Secure random values are unavailable');
    }
    var bytes = source.getRandomValues(new Uint8Array(16));
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    var hex = Array.from(bytes, function (byte) {
      return byte.toString(16).padStart(2, '0');
    });
    return hex.slice(0, 4).join('') + '-' + hex.slice(4, 6).join('') + '-' +
      hex.slice(6, 8).join('') + '-' + hex.slice(8, 10).join('') + '-' +
      hex.slice(10).join('');
  };
})(window);
