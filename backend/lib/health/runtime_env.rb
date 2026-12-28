require 'uri'

module Health
  module RuntimeEnv
    module_function

    def validate!(env, mode)
      transport = env.fetch('HEALTH_TRANSPORT', 'https')
      raise ArgumentError, 'Invalid Health transport mode' unless %w[http https].include?(transport)

      origin = public_origin(env.fetch('HEALTH_ORIGIN'), transport)
      return true unless mode == 'auth'

      issuer_transport = env.fetch('ID_PUBLIC_TRANSPORT', 'https')
      raise ArgumentError, 'Invalid ID public transport mode' unless %w[http https].include?(issuer_transport)
      issuer = public_origin(env.fetch('ID_ISSUER'), issuer_transport)
      raise ArgumentError, 'Invalid issuer' if Health.origin_key(issuer) == Health.origin_key(origin)
      raise ArgumentError, 'Invalid callback' unless env.fetch('HEALTH_CALLBACK') == "#{env.fetch('HEALTH_ORIGIN')}/auth/callback"

      %w[ID_TOKEN_URL ID_JWKS_URL].each do |key|
        endpoint = URI(env.fetch(key))
        unless endpoint.scheme == 'https' && endpoint.host && !endpoint.userinfo && !endpoint.query && !endpoint.fragment
          raise ArgumentError, "Invalid trusted ID service endpoint: #{key}"
        end
      end
      raise ArgumentError, 'Missing SSO client id' if env.fetch('SSO_CLIENT_ID', 'zenit-health').empty?
      secret = env.fetch('SSO_CLIENT_SECRET') { env.fetch('ID_CLIENT_SECRET', '') }
      raise ArgumentError, 'Missing SSO client secret' if secret.empty?
      true
    rescue URI::InvalidURIError
      raise ArgumentError, 'Invalid service origin or endpoint'
    end

    def public_origin(value, expected_scheme)
      uri = URI(value)
      unless uri.scheme == expected_scheme && uri.host && uri.path.to_s.empty? &&
          !uri.userinfo && !uri.query && !uri.fragment && uri.port.between?(1, 65_535)
        raise ArgumentError, 'Invalid public service origin'
      end
      uri
    end
    private_class_method :public_origin
  end
end
