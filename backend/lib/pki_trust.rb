# frozen_string_literal: true

require 'openssl'
require 'digest'
require 'uri'

module Health
  
  
  module PKITrust
    VERDICTS = %w[
      VERIFIED UNTRUSTED CERTIFICATE_REJECTED IDENTITY_MISMATCH REVOKED
      CRL_INVALID CRL_STALE INVALID_INPUT VERIFIER_ERROR
    ].freeze

    class Rejected < StandardError
      attr_reader :verdict

      def initialize(verdict)
        @verdict = verdict
        super(verdict)
      end
    end

    module_function

    def verify(root_pem:, root_sha256:, issuer_pem:, issuer_sha256:, leaf_pem:, crl_der:,
               expected_team_id:, expected_subject: nil, now: Time.now.utc)
      raise Rejected, 'INVALID_INPUT' unless valid_team?(expected_team_id)

      root = parse_certificate(root_pem)
      issuer = parse_certificate(issuer_pem)
      leaf = parse_certificate(leaf_pem)
      verify_pin!(root, root_sha256)
      verify_pin!(issuer, issuer_sha256)
      verify_ca!(root, root: true)
      verify_ca!(issuer, root: false)

      unless root.subject.to_der == root.issuer.to_der && root.verify(root.public_key) &&
             common_name(root) == "ZENIT ID Root #{expected_team_id}"
        raise Rejected, 'UNTRUSTED'
      end
      unless issuer.issuer.to_der == root.subject.to_der && common_name(issuer) == "ZENIT ID Issuing #{expected_team_id}" &&
             issuer.verify(root.public_key)
        raise Rejected, 'UNTRUSTED'
      end
      verify_time!(root, now, 'UNTRUSTED')
      verify_time!(issuer, now, 'UNTRUSTED')

      unless leaf.issuer.to_der == issuer.subject.to_der && leaf.verify(issuer.public_key)
        raise Rejected, 'CERTIFICATE_REJECTED'
      end
      verify_time!(leaf, now, 'CERTIFICATE_REJECTED')
      verify_leaf_profile!(leaf)
      team, subject = leaf_identity(leaf)
      unless team == expected_team_id && (expected_subject.nil? || expected_subject.empty? || subject == expected_subject)
        raise Rejected, 'IDENTITY_MISMATCH'
      end
      unless leaf.subject.to_a.select { |name, _value, _type| name == 'CN' }.map { |_name, value, _type| value } == ["ZENIT ID #{subject}"]
        raise Rejected, 'IDENTITY_MISMATCH'
      end

      store = OpenSSL::X509::Store.new
      store.add_cert(root)
      store.time = now
      unless store.verify(leaf, [issuer])
        raise Rejected, 'CERTIFICATE_REJECTED'
      end

      verify_crl!(crl_der, issuer, leaf.serial, now)
      { 'verdict' => 'VERIFIED' }
    rescue Rejected => error
      { 'verdict' => error.verdict }
    rescue OpenSSL::OpenSSLError, ArgumentError, TypeError, NoMethodError
      { 'verdict' => 'INVALID_INPUT' }
    rescue StandardError
      { 'verdict' => 'VERIFIER_ERROR' }
    end

    def parse_certificate(bytes)
      raise Rejected, 'INVALID_INPUT' unless bytes.is_a?(String) && bytes.bytesize.between?(1, 65_536)

      block, rest = pem_block(bytes, 'CERTIFICATE')
      raise Rejected, 'INVALID_INPUT' unless rest.strip.empty?

      OpenSSL::X509::Certificate.new(block)
    rescue OpenSSL::X509::CertificateError
      raise Rejected, 'INVALID_INPUT'
    end
    private_class_method :parse_certificate

    def pem_block(bytes, type)
      match = bytes.match(/\A\s*-----BEGIN #{Regexp.escape(type)}-----\s*(.*?)\s*-----END #{Regexp.escape(type)}-----\s*\z/m)
      raise Rejected, 'INVALID_INPUT' unless match

      ["-----BEGIN #{type}-----\n#{match[1]}\n-----END #{type}-----\n", '']
    end
    private_class_method :pem_block

    def verify_pin!(certificate, expected)
      unless expected.is_a?(String) && expected.match?(/\A[0-9a-fA-F]{64}\z/)
        raise Rejected, 'INVALID_INPUT'
      end

      actual = Digest::SHA256.hexdigest(certificate.to_der)
      unless OpenSSL.fixed_length_secure_compare(actual.downcase, expected.downcase)
        raise Rejected, 'UNTRUSTED'
      end
    end
    private_class_method :verify_pin!

    def verify_ca!(certificate, root:)
      constraints = extension_value(certificate, 'basicConstraints')
      usage = extension_value(certificate, 'keyUsage')
      unless constraints&.match?(/(?:\A|,\s*)CA:TRUE(?:,|\z)/) &&
             usage && usage_tokens(usage).include?('certificate sign') && usage_tokens(usage).include?('crl sign')
        raise Rejected, 'UNTRUSTED'
      end
    end
    private_class_method :verify_ca!

    def verify_leaf_profile!(leaf)
      constraints = extension_value(leaf, 'basicConstraints')
      usage = extension_value(leaf, 'keyUsage')
      eku = extension_value(leaf, 'extendedKeyUsage')
      unless constraints&.match?(/(?:\A|,\s*)CA:FALSE(?:,|\z)/) &&
             usage_tokens(usage || '').include?('digital signature') &&
             eku_tokens(eku || '').include?('tls web client authentication')
        raise Rejected, 'CERTIFICATE_REJECTED'
      end
    end
    private_class_method :verify_leaf_profile!

    def leaf_identity(leaf)
      san = extension_value(leaf, 'subjectAltName')
      uris = (san || '').split(/,\s*/).select { |value| value.start_with?('URI:') }
      return [nil, nil] unless uris.length == 1

      match = uris.first.match(/\AURI:urn:zenit:team:([A-Za-z0-9][A-Za-z0-9_-]{0,63}):subject:([A-Za-z0-9][A-Za-z0-9._~-]{0,127})\z/)
      return [nil, nil] unless match

      [match[1], match[2]]
    end
    private_class_method :leaf_identity

    def verify_crl!(bytes, issuer, serial, now)
      raise Rejected, 'CRL_INVALID' unless bytes.is_a?(String) && bytes.bytesize.between?(1, 4 * 1024 * 1024)

      crl = OpenSSL::X509::CRL.new(bytes) 
      number = crl.extensions.find { |ext| ext.oid == 'crlNumber' }
      number_value = number&.value.to_s[/\A\s*(\d+)/, 1]
      unless crl.issuer.to_s == issuer.subject.to_s && number_value && number_value.to_i.positive? &&
             crl.verify(issuer.public_key)
        raise Rejected, 'CRL_INVALID'
      end
      unless crl.last_update && crl.next_update && now >= crl.last_update && now < crl.next_update
        raise Rejected, 'CRL_STALE'
      end
      if crl.revoked.any? { |entry| entry.serial == serial }
        raise Rejected, 'REVOKED'
      end
    rescue OpenSSL::X509::CRLError, OpenSSL::OpenSSLError
      raise Rejected, 'CRL_INVALID'
    end
    private_class_method :verify_crl!

    def verify_time!(certificate, now, verdict)
      raise Rejected, verdict unless now >= certificate.not_before && now < certificate.not_after
    end
    private_class_method :verify_time!

    def extension_value(certificate, oid)
      certificate.extensions.find { |ext| ext.oid == oid }&.value
    end
    private_class_method :extension_value

    def common_name(certificate)
      certificate.subject.to_a.select { |name, _value, _type| name == 'CN' }.map { |_name, value, _type| value }.first
    end
    private_class_method :common_name

    def usage_tokens(value)
      value.downcase.split(/,\s*/).map(&:strip)
    end
    private_class_method :usage_tokens

    def eku_tokens(value)
      value.downcase.split(/,\s*/).map(&:strip)
    end
    private_class_method :eku_tokens

    def valid_team?(team)
      team.is_a?(String) && team.match?(/\A[A-Za-z0-9][A-Za-z0-9_-]{0,63}\z/)
    end
    private_class_method :valid_team?
  end
end
