FROM busybox:1.37.0

RUN mkdir -p /var/tmp /review
COPY --chmod=755 review.sh review-workspace.sh /usr/local/bin/

WORKDIR /review
CMD ["/usr/local/bin/review.sh"]
