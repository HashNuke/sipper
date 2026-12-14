defmodule Sipper.SecureRoute do
  @moduledoc false

  # RFC 5630 §5.1.1.2. Hop TLS alone does not imply a SIPS Contact.
  @spec secure_contact?(boolean(), boolean()) :: boolean()
  def secure_contact?(true, _top_route), do: true
  def secure_contact?(false, top_route), do: top_route
end
